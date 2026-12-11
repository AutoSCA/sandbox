import { config } from './src/config.js';
import { runScannerJob } from './src/app.js';
import { ensureGrypeDb } from './src/scanner/grype/grypeScanner.js';
import { readDynamo } from './src/utils/readDynamo.js';

const POLL_INTERVAL_MS = config.worker.pollIntervalMs;
const MAX_CONCURRENT_JOBS = config.worker.maxConcurrentJobs;
const ENABLE_LOG = config.worker.enableLog;
const GRYPE_DB_REFRESH_INTERVAL_MS = 6 * 60 * 60 * 1000; // 6시간마다 단독으로 Grype DB 최신화
const IN_PROGRESS_STATUSES = [1, 2, 3, 4, 5, 6];

const log = (...args) => { if (ENABLE_LOG) console.log(...args); };
const logError = (...args) => { if (ENABLE_LOG) console.error(...args); };

// 현재 실행 중인 작업(scanner_uuid) 중복 실행 방지용 Set
const activeJobs = new Set();
// 서버 시작 시 감지된 중단 작업(scanner_status 1~6) 우선 복구 대기열
const recoveryQueue = [];

let shuttingDown = false;
let pollTimer = null;
let grypeRefreshTimer = null;

function startJob(item, { resume = false } = {}) {
    const uuid = item?.scanner_uuid;
    if (!uuid || activeJobs.has(uuid)) return;

    activeJobs.add(uuid);
    runScannerJob(item, {
        resume,
        isShuttingDown: () => shuttingDown
    }).finally(() => {
        activeJobs.delete(uuid);
    });
}

// 서버 시작 시 1회 실행: 이전 실행 중 중단(status 1~6)된 작업들을 복구 대기열에 적재
async function loadInterruptedJobs() {
    try {
        const dynamoResult = await readDynamo(IN_PROGRESS_STATUSES, true);
        if (!dynamoResult.result) {
            logError('[scanner-server] 중단 작업 조회 실패:', dynamoResult.data);
            return;
        }

        const interrupted = (dynamoResult.data ?? []).filter((item) => item?.scanner_uuid);
        if (interrupted.length === 0) {
            return;
        }

        recoveryQueue.push(...interrupted);
        log(`[scanner-server] 이전 실행 중 중단된 작업 ${interrupted.length}건 감지 -> 로컬 폴더(downloads/results) 기반으로 이어서 복구합니다.`);
    }
    catch (error) {
        logError('[scanner-server] 중단 작업 복구 초기화 에러:', error.message);
    }
}

async function pollPendingJobs() {
    if (shuttingDown) {
        return;
    }

    try {
        let availableSlots = MAX_CONCURRENT_JOBS - activeJobs.size;
        if (availableSlots <= 0) {
            return;
        }

        // 1. 중단 복구 대기열(status 1~6)을 우선 실행
        let startedRecovery = 0;
        while (availableSlots > 0 && recoveryQueue.length > 0) {
            const item = recoveryQueue.shift();
            if (!item?.scanner_uuid || activeJobs.has(item.scanner_uuid)) continue;
            startJob(item, { resume: true });
            startedRecovery += 1;
            availableSlots -= 1;
        }
        if (startedRecovery > 0) {
            log(`[scanner-server] 중단 작업 ${startedRecovery}건 이어서 실행 시작 (현재 실행 중: ${activeJobs.size}/${MAX_CONCURRENT_JOBS})`);
        }

        if (availableSlots <= 0 || shuttingDown) {
            return;
        }

        // 2. 남은 슬롯에 신규 대기 작업(scanner_status = 0) 실행
        const dynamoResult = await readDynamo(0, true);
        if (!dynamoResult.result) {
            logError('[scanner-server] DynamoDB 조회 실패:', dynamoResult.data);
            return;
        }

        const pendingItems = (dynamoResult.data ?? [])
            .filter((item) => item?.scanner_uuid && !activeJobs.has(item.scanner_uuid))
            .slice(0, availableSlots);

        if (pendingItems.length === 0) {
            return;
        }

        log(`\n[scanner-server] 대기 작업 ${pendingItems.length}건 실행 시작 (현재 실행 중: ${activeJobs.size}/${MAX_CONCURRENT_JOBS})`);

        for (const item of pendingItems) {
            startJob(item, { resume: false });
        }
    }
    catch (error) {
        logError('[scanner-server] 폴링 루프 에러:', error.message);
    }
}

function handleShutdown(signal) {
    if (shuttingDown) return;
    shuttingDown = true;

    if (pollTimer) clearInterval(pollTimer);
    if (grypeRefreshTimer) clearInterval(grypeRefreshTimer);

    log(`\n[scanner-server] 종료 신호(${signal}) 수신 -> 신규 작업을 중지하고 진행 중인 작업(${activeJobs.size}건)의 상태와 로컬 파일을 보존합니다.`);

    if (activeJobs.size === 0) {
        process.exit(0);
    }

    // 진행 중이던 작업이 ShutdownAbortError 를 감지해 정리할 짧은 여유 시간을 준 뒤 종료
    const checkExit = setInterval(() => {
        if (activeJobs.size === 0) {
            clearInterval(checkExit);
            process.exit(0);
        }
    }, 100);

    setTimeout(() => {
        clearInterval(checkExit);
        process.exit(0);
    }, 2000).unref();
}

process.on('SIGINT', () => handleShutdown('SIGINT'));
process.on('SIGTERM', () => handleShutdown('SIGTERM'));

log('====================================================');
log(' AutoSCA Scanner Worker Server 시작');
log(` 테이블: ${config.tables.scanner} / ${config.tables.scannerReport} | S3: ${config.s3.bucket}`);
log(` DynamoDB 폴링 주기: ${POLL_INTERVAL_MS / 1000}초 | 최대 동시 작업 수: ${MAX_CONCURRENT_JOBS}건`);
log('====================================================');

// 서버 시작 시 Grype DB 상태 단독 검증/복구 후 폴링 시작 (병렬 스캔 중 DB 충돌 원천 방지)
try {
    await ensureGrypeDb({ checkUpdate: true, log });
}
catch (error) {
    logError('[scanner-server] 초기 Grype DB 점검 실패 (스캔 시 자동 복구 재시도 예정):', error.message);
}

// 6시간마다 실행 중인 Grype 스캔 완료 후 단독으로 DB 최신화
grypeRefreshTimer = setInterval(() => {
    if (shuttingDown) return;
    ensureGrypeDb({ checkUpdate: true, log }).catch((error) => {
        logError('[scanner-server] 주기적 Grype DB 갱신 실패:', error.message);
    });
}, GRYPE_DB_REFRESH_INTERVAL_MS);

// 이전 실행에서 중단된 작업(status 1~6) 먼저 복구 대기열에 로드 후 즉시 폴링 시작
await loadInterruptedJobs();
await pollPendingJobs();
pollTimer = setInterval(pollPendingJobs, POLL_INTERVAL_MS);
