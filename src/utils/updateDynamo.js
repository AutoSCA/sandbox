import { UpdateCommand } from '@aws-sdk/lib-dynamodb';
import { config, getDocClient } from '../config.js';

// DynamoDB 스캐너 테이블에서 특정 scanner_uuid 행의 scanner_status(및 선택적 completed_at) 값을 변경
export async function updateDynamo(scannerUuid, status, options = {}) {
    try {
        if (scannerUuid === undefined || scannerUuid === null || String(scannerUuid).trim() === '') {
            throw new Error('변경할 대상의 scanner_uuid 값이 비어있습니다.');
        }

        if (status === undefined || status === null || String(status).trim() === '') {
            throw new Error('변경할 scanner_status 값이 비어있습니다.');
        }

        const tableName = config.tables.scanner;
        if (!tableName) {
            throw new Error('DynamoDB 스캐너 테이블명(DYNAMO_DB_TABLE_SCANNER)이 설정되지 않았습니다.');
        }

        const docClient = getDocClient();

        let completedAt = null;
        if (options?.completedAt === true) {
            completedAt = Math.floor(Date.now() / 1000);
        } else if (typeof options?.completedAt === 'number' && Number.isFinite(options.completedAt) && options.completedAt > 0) {
            completedAt = Math.floor(options.completedAt);
        } else if (typeof options?.completedAt === 'string' && options.completedAt.trim() !== '') {
            const trimmed = options.completedAt.trim();
            const asNum = Number(trimmed);
            if (Number.isFinite(asNum) && asNum > 0) {
                completedAt = Math.floor(asNum);
            } else {
                const parsedMs = Date.parse(trimmed);
                if (!Number.isNaN(parsedMs)) {
                    completedAt = Math.floor(parsedMs / 1000);
                }
            }
        }

        const updateExpression = completedAt !== null
            ? 'SET scanner_status = :status, completed_at = :completedAt'
            : 'SET scanner_status = :status';

        const expressionAttributeValues = completedAt !== null
            ? {
                ':status': String(status),
                ':completedAt': completedAt
            }
            : {
                ':status': String(status)
            };

        const response = await docClient.send(new UpdateCommand({
            TableName: tableName,
            Key: {
                scanner_uuid: String(scannerUuid)
            },
            UpdateExpression: updateExpression,
            ExpressionAttributeValues: expressionAttributeValues,
            ReturnValues: 'ALL_NEW'
        }));

        return {
            result: true,
            data: response.Attributes ?? null
        };
    }
    catch (error) {
        return {
            result: false,
            data: error.message
        };
    }
}
