import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { S3Client } from '@aws-sdk/client-s3';
import { DynamoDBDocumentClient } from '@aws-sdk/lib-dynamodb';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

dotenv.config({ path: path.resolve(__dirname, '../.env'), quiet: true });

export const config = {
    aws: {
        accessKeyId: process.env.AWS_ACCESS_KEY_ID?.trim() || '',
        secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY?.trim() || '',
        region: process.env.AWS_REGION?.trim() || 'ap-northeast-2'
    },
    s3: {
        bucket: process.env.S3_BUCKET?.trim() || 'autosca'
    },
    tables: {
        scanner: process.env.DYNAMO_DB_TABLE_SCANNER?.trim() || 'autosca-scanner',
        scannerReport: process.env.DYNAMO_DB_TABLE_SCANNER_REPORT?.trim() || 'autosca-scanner-report'
    },
    paths: {
        downloadDir: (process.env.DOWNLOAD_DIR || './downloads').replace(/[\\/]+$/, ''),
        resultDir: (process.env.RESULT_DIR || './results').replace(/[\\/]+$/, '')
    },
    worker: {
        pollIntervalMs: Number(process.env.POLL_INTERVAL_MS) || 5000,
        maxConcurrentJobs: Number(process.env.MAX_CONCURRENT_JOBS) || 3,
        enableLog: String(process.env.ENABLE_LOG ?? 'true').toLowerCase() === 'true'
    }
};

let cachedDocClient = null;
let cachedS3Client = null;

function buildAwsClientConfig() {
    const { accessKeyId, secretAccessKey, region } = config.aws;
    if (!accessKeyId || !secretAccessKey || !region) {
        throw new Error('AWS 환경변수(AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION)가 설정되지 않았습니다.');
    }
    return {
        region,
        credentials: {
            accessKeyId,
            secretAccessKey
        }
    };
}

export function getDocClient() {
    if (!cachedDocClient) {
        const client = new DynamoDBClient(buildAwsClientConfig());
        cachedDocClient = DynamoDBDocumentClient.from(client);
    }
    return cachedDocClient;
}

export function getS3Client() {
    if (!cachedS3Client) {
        cachedS3Client = new S3Client(buildAwsClientConfig());
    }
    return cachedS3Client;
}
