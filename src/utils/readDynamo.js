import { ScanCommand } from '@aws-sdk/lib-dynamodb';
import { config, getDocClient } from '../config.js';

// DynamoDB 스캐너 테이블에서 지정한 scanner_status(단일 값 또는 배열)인 행을 조회하여 반환
// all = true 이면 전체 배열(created_at 오름차순), false 이면 첫 번째 항목 반환
export async function readDynamo(statuses = 0, all = false) {
    try {
        const tableName = config.tables.scanner;
        if (!tableName) {
            throw new Error('DynamoDB 스캐너 테이블명(DYNAMO_DB_TABLE_SCANNER)이 설정되지 않았습니다.');
        }

        const statusList = (Array.isArray(statuses) ? statuses : [statuses])
            .map((v) => Number(v))
            .filter((v) => Number.isFinite(v));

        if (statusList.length === 0) {
            throw new Error('조회할 scanner_status 값이 올바르지 않습니다.');
        }

        const docClient = getDocClient();
        const exprValues = {};
        const clauses = statusList.map((st, idx) => {
            exprValues[`:sStr${idx}`] = String(st);
            exprValues[`:sNum${idx}`] = st;
            return `(scanner_status = :sStr${idx} OR scanner_status = :sNum${idx})`;
        });
        const filterExpression = clauses.join(' OR ');

        const items = [];
        const nowSec = Math.floor(Date.now() / 1000);
        let lastEvaluatedKey;

        do {
            const response = await docClient.send(new ScanCommand({
                TableName: tableName,
                FilterExpression: filterExpression,
                ExpressionAttributeValues: exprValues,
                ...(lastEvaluatedKey ? { ExclusiveStartKey: lastEvaluatedKey } : {})
            }));

            for (const item of response.Items ?? []) {
                // 만료된 게스트 작업(TTL 경과)은 무시
                if (item?.ttl !== undefined && nowSec > Number(item.ttl)) {
                    continue;
                }
                items.push(item);
            }

            lastEvaluatedKey = response.LastEvaluatedKey;
        } while (lastEvaluatedKey);

        // 먼저 등록된 작업부터 순차 처리 (FIFO)
        items.sort((a, b) => Number(a.created_at ?? 0) - Number(b.created_at ?? 0));

        return {
            result: true,
            data: all ? items : (items[0] ?? null)
        };
    }
    catch (error) {
        return {
            result: false,
            data: error.message
        };
    }
}
