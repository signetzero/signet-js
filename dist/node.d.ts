import type { Instance, Storage } from './client.js';
/** Stores the license as JSON in `file` (mode 600: it holds the license key). */
export declare function fileStorage(file: string): Storage;
/** The `machine` instance: a random ID created on first run and kept in `idFile`,
    sent as its SHA-256. No hostnames, MAC addresses or serials. A reinstall that
    loses the file counts as a new machine. */
export declare function machineInstance(idFile: string, label?: string): Promise<Instance>;
