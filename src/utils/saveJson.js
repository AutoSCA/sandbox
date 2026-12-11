import fs from 'fs/promises';
import path from 'path';

// 임시 파일에 먼저 기록한 뒤 원자적 rename 으로 교체하여 중단/재시작 시 JSON 파일 손상 방지
export async function saveJson(jsonData, savePath) {
    const resolvedPath = path.resolve(savePath);
    const tmpPath = `${resolvedPath}.tmp-${process.pid}-${Date.now()}`;

    try {
        await fs.mkdir(path.dirname(resolvedPath), { recursive: true });

        const jsonString = JSON.stringify(jsonData, null, 2);
        await fs.writeFile(tmpPath, jsonString, 'utf-8');
        await fs.rename(tmpPath, resolvedPath);

        return {
            result: true,
            data: null
        };
    }
    catch (error) {
        await fs.rm(tmpPath, { force: true }).catch(() => {});
        return {
            result: false,
            data: error.message
        };
    }
}
