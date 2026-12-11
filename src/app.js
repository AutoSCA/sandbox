import fs from 'fs/promises';
import path from 'path';
import { config } from './config.js';
import { downloadGithub } from './utils/downloadGithub.js';
import { osvScanner } from './scanner/osv-scanner/osvScanner.js';
import { grypeScanner } from './scanner/grype/grypeScanner.js';
import { trivyScanner } from './scanner/trivy/trivyScanner.js';
import { saveJson } from './utils/saveJson.js';
import { normalizeResult } from './utils/normalizeResult.js';
import { createPdf } from './utils/createPdf.js';
import { deletePath } from './utils/deletePath.js';
import { uploadS3 } from './utils/uploadS3.js';
import { updateDynamo } from './utils/updateDynamo.js';
import { putReportDynamo } from './utils/putReportDynamo.js';

const BASE_DOWNLOAD_DIR = config.paths.downloadDir;
const BASE_RESULT_DIR = config.paths.resultDir;
const ENABLE_LOG = config.worker.enableLog;

const log = (...args) => { if (ENABLE_LOG) console.log(...args); };
const logError = (...args) => { if (ENABLE_LOG) console.error(...args); };

class ShutdownAbortError extends Error {
    constructor() {
        super('서버 종료 신호로 작업을 일시 중단합니다.');
        this.name = 'ShutdownAbortError';
    }
}

// DynamoDB 진행 상태(scanner_status) 및 선택적 종료 일시(completed_at) 변경 헬퍼
async function updateStatus(scannerUuid, status, description, options = {}) {
    const res = await updateDynamo(scannerUuid, status, options);
    if (res.result) {
        const suffix = options?.completedAt ? ` [completed_at: ${options.completedAt}]` : '';
        log(`[${scannerUuid}] 상태 변경 완료 -> ${status} (${description})${suffix}`);
    } else {
        logError(`[${scannerUuid}] 상태 변경 실패 (${status} - ${description}):`, res.data);
    }
}

// 강제 종료 시 남아 있을 수 있는 임시(.tmp-*) 파일/폴더 정리
async function cleanupStaleTempEntries(parentDir, prefix = '') {
    const entries = await fs.readdir(parentDir).catch(() => []);
    for (const entry of entries) {
        if (prefix && !entry.startsWith(prefix)) continue;
        if (entry.includes('.tmp-')) {
            await deletePath(path.join(parentDir, entry));
        }
    }
}

// 다운로드 폴더가 정상적으로 존재하는지 검사 (downloadGithub 이 완료 시에만 원자적 rename 수행)
async function isValidDownloadDir(dirPath) {
    try {
        const stat = await fs.stat(dirPath);
        if (!stat.isDirectory()) return false;
        const entries = await fs.readdir(dirPath);
        return entries.length > 0;
    }
    catch {
        return false;
    }
}

// JSON 결과 파일이 손상 없이 파싱 가능한지 검사
async function readValidJsonFile(filePath, validator = null) {
    try {
        const raw = await fs.readFile(filePath, 'utf-8');
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object') return null;
        if (validator && !validator(parsed)) return null;
        return parsed;
    }
    catch {
        return null;
    }
}

// PDF 보고서 파일의 헤더(%PDF-)와 트레일러(%%EOF) 무결성 검사
async function isValidPdfFile(pdfPath) {
    let handle = null;
    try {
        const stat = await fs.stat(pdfPath);
        if (!stat.isFile() || stat.size < 100) return false;

        handle = await fs.open(pdfPath, 'r');
        const headBuf = Buffer.alloc(5);
        await handle.read(headBuf, 0, 5, 0);
        if (headBuf.toString('ascii') !== '%PDF-') return false;

        const tailLen = Math.min(64, stat.size);
        const tailBuf = Buffer.alloc(tailLen);
        await handle.read(tailBuf, 0, tailLen, stat.size - tailLen);
        return tailBuf.toString('ascii').includes('%%EOF');
    }
    catch {
        return false;
    }
    finally {
        if (handle) await handle.close().catch(() => {});
    }
}

// 개별 스캐너 실행 + JSON 결과 원자적 저장
async function runScanner(scannerUuid, name, scanner, targetPath, savePath) {
    log(`[${scannerUuid}] [${name}] 스캔 시작...`);
    const start = Date.now();
    const result = await scanner(targetPath);
    const elapsed = ((Date.now() - start) / 1000).toFixed(1);

    if (!result.result) {
        throw new Error(`[${name}] 스캔 실패 (${elapsed}s): ${result.data}`);
    }

    const saveResult = await saveJson(result.data, savePath);
    if (!saveResult.result) {
        throw new Error(`[${name}] 파일 저장 실패: ${saveResult.data}`);
    }

    log(`[${scannerUuid}] [${name}] 스캔 및 저장 완료 (${elapsed}s)`);
}

// 단일 점검 대상(item)에 대한 전체 스캐너 파이프라인 실행 (resume=true 시 로컬 산출물 검사 후 이어하기)
export async function runScannerJob(item, options = {}) {
    const scannerUuid = item?.scanner_uuid;
    const githubUrl = item?.github_url;
    const rawTtl = Number(item?.ttl);
    const guestTtl = Number.isInteger(rawTtl) && rawTtl > 0 ? rawTtl : null;
    const isGuest = guestTtl !== null;
    const resume = Boolean(options?.resume);
    const isShuttingDown = typeof options?.isShuttingDown === 'function' ? options.isShuttingDown : () => false;

    const assertNotShuttingDown = () => {
        if (isShuttingDown()) {
            throw new ShutdownAbortError();
        }
    };

    if (!scannerUuid || !githubUrl) {
        logError('[scanner] 필수 정보(scanner_uuid, github_url)가 누락되었습니다:', item);
        return { result: false, data: '필수 정보 누락' };
    }

    // 병렬 실행 시 서로 충돌하지 않도록 scanner_uuid 별로 다운로드 및 결과 폴더 분리
    const downloadPath = `${BASE_DOWNLOAD_DIR}/${scannerUuid}`;
    const resultDir = `${BASE_RESULT_DIR}/${scannerUuid}`;
    const osvResultPath = `${resultDir}/result-osv.json`;
    const grypeResultPath = `${resultDir}/result-grype.json`;
    const trivyResultPath = `${resultDir}/result-trivy.json`;
    const normalizedResultPath = `${resultDir}/result-normalized.json`;
    const pdfReportPath = `${resultDir}/report.pdf`;

    const initialStatus = Number(item?.scanner_status);
    let currentStatus = Number.isFinite(initialStatus) && initialStatus > 0 ? initialStatus : 0;

    try {
        if (resume) {
            log(`\n[${scannerUuid}] 중단된 점검 이어서 시작 (기존 상태: ${currentStatus}단계): ${githubUrl}`);
        } else {
            log(`\n[${scannerUuid}] 점검 시작: ${githubUrl}`);
        }

        // 이전 강제 종료 시 남았을 수 있는 임시(.tmp-*) 파일/폴더만 선제 정리
        await cleanupStaleTempEntries(BASE_DOWNLOAD_DIR, `${scannerUuid}.tmp-`);
        await cleanupStaleTempEntries(resultDir);

        // 재개 시 이미 정규화 보고서(result-normalized.json)가 온전하면 1~5단계 전체 건너뛰기
        let normalizedData = resume
            ? await readValidJsonFile(normalizedResultPath, (d) => Array.isArray(d?.vulnerabilities))
            : null;

        if (normalizedData) {
            log(`[${scannerUuid}] 기존 정규화 결과(result-normalized.json) 재사용 -> 1~5단계 건너뜀`);
        } else {
            // 1. 소스 코드 다운로드 (status: 1, 실패 시: 10)
            let targetPath = null;
            if (resume && await isValidDownloadDir(downloadPath)) {
                targetPath = path.resolve(downloadPath);
                log(`[${scannerUuid}] 기존 다운로드 폴더 재사용 -> 1단계 건너뜀`);
            } else {
                assertNotShuttingDown();
                currentStatus = 1;
                await updateStatus(scannerUuid, currentStatus, '소스 코드 다운로드 시작');
                await deletePath(downloadPath);

                const downloadResult = await downloadGithub(githubUrl, downloadPath);
                if (!downloadResult.result) {
                    throw new Error(`다운로드 실패: ${downloadResult.data}`);
                }
                targetPath = downloadResult.data;
            }

            // 2. 스캐너 3종 순차 실행 (status: 2 ~ 4, 실패 시: 20 ~ 40)
            if (resume && await readValidJsonFile(osvResultPath)) {
                log(`[${scannerUuid}] [osv-scanner] 기존 결과 파일 재사용 -> 2단계 건너뜀`);
            } else {
                assertNotShuttingDown();
                currentStatus = 2;
                await updateStatus(scannerUuid, currentStatus, 'osv-scanner 실행 시작');
                await runScanner(scannerUuid, 'osv-scanner', osvScanner, targetPath, osvResultPath);
            }

            if (resume && await readValidJsonFile(grypeResultPath)) {
                log(`[${scannerUuid}] [grype] 기존 결과 파일 재사용 -> 3단계 건너뜀`);
            } else {
                assertNotShuttingDown();
                currentStatus = 3;
                await updateStatus(scannerUuid, currentStatus, 'grype 실행 시작');
                await runScanner(scannerUuid, 'grype', grypeScanner, targetPath, grypeResultPath);
            }

            if (resume && await readValidJsonFile(trivyResultPath)) {
                log(`[${scannerUuid}] [trivy] 기존 결과 파일 재사용 -> 4단계 건너뜀`);
            } else {
                assertNotShuttingDown();
                currentStatus = 4;
                await updateStatus(scannerUuid, currentStatus, 'trivy 스캔 시작');
                await runScanner(scannerUuid, 'trivy', trivyScanner, targetPath, trivyResultPath);
            }

            // 3. 스캔 결과 정규화 및 병합 (status: 5, 실패 시: 50)
            assertNotShuttingDown();
            currentStatus = 5;
            await updateStatus(scannerUuid, currentStatus, '스캔 결과 정리');

            // 보고서(PDF/JSON)와 DB(completed_at)가 동일한 완료 시각을 공유하도록 단일 Unix 초 스탬프 생성
            const reportTimestampSec = Math.floor(Date.now() / 1000);
            const normalized = await normalizeResult(
                osvResultPath,
                grypeResultPath,
                trivyResultPath,
                normalizedResultPath,
                githubUrl,
                reportTimestampSec
            );

            if (!normalized.result) {
                throw new Error(`결과 정리 실패: ${normalized.data}`);
            }
            normalizedData = normalized.data;
        }

        // 4. 보고서 작성 및 저장 (status: 6, 실패 시: 60)
        // 로그인: PDF 생성 + S3 업로드 + JSON DB 저장 / 비로그인: PDF·S3 생략 + TTL 포함 JSON DB 저장
        assertNotShuttingDown();
        currentStatus = 6;
        await updateStatus(scannerUuid, currentStatus, '보고서 생성 시작');

        if (!isGuest) {
            if (resume && await isValidPdfFile(pdfReportPath)) {
                log(`[${scannerUuid}] 기존 PDF 보고서(report.pdf) 재사용 -> PDF 생성 건너뜀`);
            } else {
                const pdf = await createPdf(normalizedResultPath, pdfReportPath, githubUrl);
                if (!pdf.result) {
                    throw new Error(`PDF 보고서 생성 실패: ${pdf.data}`);
                }
            }

            assertNotShuttingDown();
            const uploadResult = await uploadS3(pdfReportPath, `${scannerUuid}/report.pdf`);
            if (!uploadResult.result) {
                throw new Error(`S3 업로드 실패 (${pdfReportPath}): ${uploadResult.data}`);
            }
            log(`[${scannerUuid}] [s3] PDF 업로드 완료: ${uploadResult.data}`);
        } else {
            log(`[${scannerUuid}] 비로그인(게스트) 요청이므로 PDF 생성 및 S3 업로드를 생략합니다.`);
        }

        assertNotShuttingDown();
        const reportSaveResult = await putReportDynamo(
            scannerUuid,
            normalizedData,
            guestTtl ? { ttl: guestTtl } : {}
        );
        if (!reportSaveResult.result) {
            throw new Error(`DynamoDB 보고서 JSON 저장 실패: ${reportSaveResult.data}`);
        }
        log(`[${scannerUuid}] [dynamodb] 보고서 JSON 저장 완료: ${reportSaveResult.data}`);

        // 5. 완료 상태 반영 (status: 7, PDF·웹 보고서와 동일한 generatedAt 초 단위를 completed_at 으로 기록)
        const completedAtSec = (
            typeof normalizedData?.generatedAt === 'number' &&
            Number.isFinite(normalizedData.generatedAt) &&
            normalizedData.generatedAt > 0
        )
            ? Math.floor(normalizedData.generatedAt)
            : Math.floor(Date.now() / 1000);

        currentStatus = 7;
        await updateStatus(scannerUuid, currentStatus, '보고서 저장 및 업로드 완료', {
            completedAt: completedAtSec
        });

        // 6. 모든 원격 저장이 끝난 뒤 로컬 임시 폴더 일괄 정리 (중단 시 이어하기를 위해 완료 전까지 보존)
        await deletePath(downloadPath);
        await deletePath(resultDir);

        log(`[${scannerUuid}] 전체 점검 파이프라인 완료!`);
        return {
            result: true,
            data: scannerUuid
        };
    }
    catch (error) {
        // 서버 종료(패치/재시작)로 인한 중단이면 오류 상태(status*10)로 바꾸지 않고 로컬 파일도 보존
        if (error?.name === 'ShutdownAbortError' || isShuttingDown()) {
            log(`[${scannerUuid}] 서버 종료 감지 -> 현재 상태(${currentStatus}단계) 및 로컬 파일(downloads/results)을 보존합니다.`);
            return {
                result: false,
                aborted: true,
                data: '서버 종료로 일시 중단'
            };
        }

        logError(`[${scannerUuid}] 파이프라인 중단 (${currentStatus}단계):`, error.message);

        // 실제 런타임 오류 발생 시 기존 status * 10 으로 오류 상태 및 종료 일시 기록
        if (currentStatus > 0) {
            const errorStatus = currentStatus * 10;
            await updateStatus(scannerUuid, errorStatus, `${currentStatus}단계 오류 발생`, {
                completedAt: Math.floor(Date.now() / 1000)
            });
        }

        // 실제 에러로 종료된 경우 남아있는 임시 폴더 정리
        await deletePath(downloadPath);
        await deletePath(resultDir);

        return {
            result: false,
            data: error.message
        };
    }
}
