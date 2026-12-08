/* Node-only helpers (CLIs, Electron main process): a file-backed store and the
   machine instance the spec asks for. Kept out of the main entry so browser
   bundles never see node: imports. */
import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { instanceId } from './token.js';
/** Stores the license as JSON in `file` (mode 600: it holds the license key). */
export function fileStorage(file) {
    return {
        async get() {
            try {
                return JSON.parse(await readFile(file, 'utf8'));
            }
            catch {
                return null;
            }
        },
        async set(v) {
            await mkdir(dirname(file), { recursive: true });
            await writeFile(file, JSON.stringify(v), { mode: 0o600 });
        },
        async clear() {
            await rm(file, { force: true });
        },
    };
}
/** The `machine` instance: a random ID created on first run and kept in `idFile`,
    sent as its SHA-256. No hostnames, MAC addresses or serials. A reinstall that
    loses the file counts as a new machine. */
export async function machineInstance(idFile, label) {
    let seed = '';
    try {
        seed = (await readFile(idFile, 'utf8')).trim();
    }
    catch { /* first run */ }
    if (!seed) {
        seed = randomUUID();
        await mkdir(dirname(idFile), { recursive: true });
        await writeFile(idFile, seed);
    }
    return { type: 'machine', id: await instanceId(seed), ...(label ? { label } : {}) };
}
