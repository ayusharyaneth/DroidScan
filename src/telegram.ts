import { createReadStream, createWriteStream, promises as fsp } from 'node:fs';
import { isAbsolute, join, resolve, sep } from 'node:path';
import { Transform } from 'node:stream';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { ReadableStream as WebReadableStream } from 'node:stream/web';
import type { Api } from 'grammy';
import { HOSTED_TELEGRAM_API_BASE } from './config';
import type { Logger } from './logger';
import { splitHtmlMessage } from './report';
import { errorMessage, formatBytes } from './util';
import type { FetchLike } from './virustotal';

export class TelegramFileTooBigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TelegramFileTooBigError';
  }
}

export class DiskFullError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DiskFullError';
  }
}

const SEND_OPTS = {
  parse_mode: 'HTML',
  link_preview_options: { is_disabled: true },
} as const;

export interface ProgressReporter {
  /** Send the initial status message for this scan. */
  begin(text: string): Promise<void>;
  /** Update the status message (no-op when the text is unchanged). */
  progress(text: string): Promise<void>;
  /** Replace the status message with the final report (split if too long). */
  final(text: string): Promise<void>;
  /** Standalone message outside the status flow (e.g. auth denial). */
  notify(text: string): Promise<void>;
}

/**
 * Sends one status message per scan and edits it as the scan progresses, so
 * the chat is not flooded with progress messages. Best-effort: if Telegram
 * rejects an edit (message deleted, etc.) we fall back to sending a new
 * message. A flood-wait transformer on the grammy Api handles rate limits.
 */
export class TelegramReporter implements ProgressReporter {
  private messageId: number | null = null;
  private lastText = '';

  constructor(
    private readonly api: Api,
    private readonly chatId: number,
    private readonly log: Logger,
  ) {}

  private async send(text: string): Promise<number> {
    const msg = await this.api.sendMessage(this.chatId, text, SEND_OPTS);
    return msg.message_id;
  }

  private async edit(text: string): Promise<void> {
    if (this.messageId === null) throw new Error('no status message yet');
    await this.api.editMessageText(this.chatId, this.messageId, text, SEND_OPTS);
  }

  async begin(text: string): Promise<void> {
    try {
      this.messageId = await this.send(text);
      this.lastText = text;
    } catch (e) {
      this.log.error('telegram.begin_failed', { chatId: this.chatId, error: errorMessage(e) });
    }
  }

  async progress(text: string): Promise<void> {
    if (text === this.lastText) return;
    try {
      if (this.messageId !== null) await this.edit(text);
      else this.messageId = await this.send(text);
      this.lastText = text;
    } catch (e) {
      // Message may have been deleted; retry once as a fresh message.
      try {
        this.messageId = await this.send(text);
        this.lastText = text;
      } catch (e2) {
        this.log.warn('telegram.progress_failed', { chatId: this.chatId, error: errorMessage(e2 ?? e) });
      }
    }
  }

  async final(text: string): Promise<void> {
    const parts = splitHtmlMessage(text);
    const first = parts[0]!;
    let firstDelivered = false;
    try {
      if (this.messageId !== null) {
        await this.edit(first);
      } else {
        this.messageId = await this.send(first);
      }
      firstDelivered = true;
    } catch (e) {
      if (/message is not modified/i.test(errorMessage(e))) {
        firstDelivered = true;
      } else {
        // Edit failed (deleted message etc.) — deliver the first part as a new message.
        try {
          this.messageId = await this.send(first);
          firstDelivered = true;
        } catch (e2) {
          this.log.error('telegram.final_failed', { chatId: this.chatId, error: errorMessage(e2) });
        }
      }
    }
    if (!firstDelivered) return;
    for (const part of parts.slice(1)) {
      try {
        await this.send(part);
      } catch (e) {
        this.log.error('telegram.final_part_failed', { chatId: this.chatId, error: errorMessage(e) });
      }
    }
  }

  async notify(text: string): Promise<void> {
    try {
      for (const part of splitHtmlMessage(text)) await this.send(part);
    } catch (e) {
      this.log.error('telegram.notify_failed', { chatId: this.chatId, error: errorMessage(e) });
    }
  }
}

export interface Downloader {
  downloadTo(fileId: string, destDir: string): Promise<{ filePath: string; bytes: number }>;
}

export interface TelegramDownloaderOptions {
  token: string;
  apiBase?: string;
  localFileRoot?: string | null;
  maxBytes: number;
  log: Logger;
  getFile: (fileId: string) => Promise<{ file_path?: string }>;
  fetchImpl?: FetchLike;
  timeoutMs?: number;
}

/**
 * Downloads a Telegram document into the scan's temp directory under a fixed
 * name. Supports both remote Bot API HTTP downloads (hosted or self-hosted)
 * and local Bot API `--local` filesystem paths. The download URL embeds the
 * bot token and local paths are internal, so neither is ever logged or
 * exposed to Telegram users. Enforces the size cap mid-stream.
 */
export class TelegramDownloader implements Downloader {
  private readonly fetchImpl: FetchLike;
  private readonly apiBase: string;

  constructor(private readonly opts: TelegramDownloaderOptions) {
    this.fetchImpl = opts.fetchImpl ?? ((input, init) => fetch(input, init));
    this.apiBase = (opts.apiBase ?? HOSTED_TELEGRAM_API_BASE).replace(/\/+$/, '');
  }

  async downloadTo(fileId: string, destDir: string): Promise<{ filePath: string; bytes: number }> {
    let info: { file_path?: string };
    try {
      info = await this.opts.getFile(fileId);
    } catch (e) {
      const msg = errorMessage(e);
      if (/file is too big/i.test(msg)) {
        throw new TelegramFileTooBigError(
          'Telegram Bot API rejected getFile because the file exceeds its download limit (20 MB on hosted api.telegram.org).',
        );
      }
      throw new Error(`Could not query file metadata from Telegram: ${msg}`);
    }

    const remotePath = info?.file_path;
    if (!remotePath) throw new Error('Telegram did not return a file path for this document');

    const dest = join(destDir, 'payload.apk');
    if (isAbsolute(remotePath)) {
      return await this.copyLocalFile(remotePath, dest);
    }
    return await this.downloadRemoteFile(remotePath, dest);
  }

  private async copyLocalFile(remotePath: string, dest: string): Promise<{ filePath: string; bytes: number }> {
    let real: string;
    try {
      real = await fsp.realpath(remotePath);
    } catch {
      throw new Error('Local Bot API file is not accessible to the scanner process');
    }

    if (this.opts.localFileRoot) {
      const root = resolve(this.opts.localFileRoot);
      const prefix = root.endsWith(sep) ? root : root + sep;
      if (real !== root && !real.startsWith(prefix)) {
        throw new Error('Local Bot API file path is outside TELEGRAM_LOCAL_FILE_ROOT');
      }
    }

    const stat = await fsp.lstat(real).catch(() => null);
    if (!stat || !stat.isFile()) {
      throw new Error('Local Bot API path is not a regular file');
    }
    if (stat.size === 0) {
      throw new Error('Downloaded file is empty');
    }
    if (stat.size > this.opts.maxBytes) {
      throw new Error(`File exceeds the scan size limit of ${formatBytes(this.opts.maxBytes)}`);
    }

    return await this.streamToDest(createReadStream(real), dest);
  }

  private async downloadRemoteFile(remotePath: string, dest: string): Promise<{ filePath: string; bytes: number }> {
    if (!isSafeRemotePath(remotePath)) {
      throw new Error('Telegram returned an invalid remote file path');
    }

    const encodedPath = remotePath.split('/').map(encodeURIComponent).join('/');
    const url = `${this.apiBase}/file/bot${this.opts.token}/${encodedPath}`;

    let res: Response;
    try {
      res = await this.fetchImpl(url, { signal: AbortSignal.timeout(this.opts.timeoutMs ?? 300_000) });
    } catch (e) {
      throw new Error(`Could not download the file from Telegram: ${errorMessage(e)}`);
    }
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`Telegram file download failed with HTTP ${res.status}`);
    }
    const rawLength = res.headers.get('content-length');
    if (rawLength !== null) {
      const declared = Number(rawLength);
      if (Number.isFinite(declared) && declared > this.opts.maxBytes) {
        await res.body?.cancel().catch(() => {});
        throw new Error(`File exceeds the scan size limit of ${formatBytes(this.opts.maxBytes)}`);
      }
    }
    if (!res.body) throw new Error('Telegram returned an empty download stream');

    return await this.streamToDest(Readable.fromWeb(res.body as unknown as WebReadableStream), dest);
  }

  private async streamToDest(source: Readable, dest: string): Promise<{ filePath: string; bytes: number }> {
    const maxBytes = this.opts.maxBytes;
    let bytes = 0;
    const counter = new Transform({
      transform(chunk: Buffer, _enc, cb) {
        bytes += chunk.length;
        if (bytes > maxBytes) {
          cb(new Error(`File exceeds the scan size limit of ${formatBytes(maxBytes)}`));
        } else {
          cb(null, chunk);
        }
      },
    });

    try {
      await pipeline(source, counter, createWriteStream(dest));
    } catch (e) {
      await fsp.unlink(dest).catch(() => {});
      if (isDiskFullError(e)) {
        throw new DiskFullError('Server temporary storage is full (ENOSPC) while saving the APK');
      }
      throw new Error(`Download failed: ${errorMessage(e)}`);
    }

    if (bytes === 0) {
      await fsp.unlink(dest).catch(() => {});
      throw new Error('Downloaded file is empty');
    }
    return { filePath: dest, bytes };
  }
}

function isSafeRemotePath(remotePath: string): boolean {
  if (!remotePath || remotePath.startsWith('/') || remotePath.includes('\\')) return false;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(remotePath)) return false;
  const segments = remotePath.split('/');
  return segments.every((s) => s.length > 0 && s !== '.' && s !== '..');
}

function isDiskFullError(e: unknown): boolean {
  return (
    typeof e === 'object' &&
    e !== null &&
    'code' in e &&
    ((e as { code?: unknown }).code === 'ENOSPC' || (e as { code?: unknown }).code === 'EDQUOT')
  );
}
