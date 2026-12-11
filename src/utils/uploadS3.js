import { PutObjectCommand } from '@aws-sdk/client-s3';
import fs from 'fs/promises';
import path from 'path';
import { config, getS3Client } from '../config.js';

const CONTENT_TYPES = {
    '.pdf': 'application/pdf',
    '.json': 'application/json; charset=utf-8',
    '.html': 'text/html; charset=utf-8',
    '.txt': 'text/plain; charset=utf-8',
    '.csv': 'text/csv; charset=utf-8',
    '.zip': 'application/zip'
};

// 로컬 파일을 읽어서 AWS S3 버킷에 업로드 (s3Key 생략 시 원본 파일명 사용)
export async function uploadS3(filePath, s3Key) {
    try {
        if (typeof filePath !== 'string' || !filePath.trim()) {
            throw new Error('업로드할 파일 경로가 비어있습니다.');
        }

        const bucket = config.s3.bucket;
        const region = config.aws.region;
        if (!bucket) {
            throw new Error('AWS S3 버킷명(S3_BUCKET)이 설정되지 않았습니다.');
        }

        const resolvedPath = path.resolve(filePath);
        const stat = await fs.stat(resolvedPath).catch(() => null);
        if (!stat || !stat.isFile()) {
            throw new Error(`업로드할 파일을 찾을 수 없습니다: ${resolvedPath}`);
        }

        const fileBuffer = await fs.readFile(resolvedPath);
        const key = s3Key
            ? String(s3Key).replaceAll('\\', '/').replace(/^\/+/, '')
            : path.basename(resolvedPath);
        const ext = path.extname(resolvedPath).toLowerCase();
        const contentType = CONTENT_TYPES[ext] ?? 'application/octet-stream';

        const s3Client = getS3Client();
        await s3Client.send(new PutObjectCommand({
            Bucket: bucket,
            Key: key,
            Body: fileBuffer,
            ContentType: contentType
        }));

        const s3Url = `https://${bucket}.s3.${region}.amazonaws.com/${encodeURI(key)}`;

        return {
            result: true,
            data: s3Url
        };
    }
    catch (error) {
        return {
            result: false,
            data: error.message
        };
    }
}
