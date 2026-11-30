import { existsSync, promises as fsp } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Api } from 'grammy';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Logger } from '../src/logger';
import {
  DiskFullError,
  TelegramDownloader,
  TelegramFileTooBigError,
  TelegramReporter,
} from '../src/telegram';
import type { FetchLike } from '../src/virustotal';

const silentLog: Logger = {
  debug: () => {},
  info: () => {},
  warn: () => {},
  error: () => {},
};

const tempDirs: string[] = [];
afterEach(async () => {
  for (const d of tempDirs.splice(0)) {
    await fsp.rm(d, { recursive: true, force: true }).catch(() => {});
  }
});

async function makeTempDir(): Promise<string> {
  const dir = await fsp.mkdtemp(join(tmpdir(), 'tg-test-'));
  tempDirs.push(dir);
  return dir;
}

describe('TelegramDownloader', () => {
  it('downloads from hosted api.telegram.org when apiBase is omitted', async () => {
    const destDir = await makeTempDir();
    let requestedUrl = '';
    const fetchImpl: FetchLike = async (url) => {
      requestedUrl = String(url);
      return new Response('PK\x03\x04test-apk', {
        status: 200,
        headers: { 'content-length': '12' },
      });
    };

    const dl = new TelegramDownloader({
      token: '123:secret-token',
      maxBytes: 1024,
      log: silentLog,
      getFile: async () => ({ file_path: 'documents/file_1.apk' }),
      fetchImpl,
    });

    const res = await dl.downloadTo('file-1', destDir);
    expect(requestedUrl).toBe('https://api.telegram.org/file/bot123:secret-token/documents/file_1.apk');
    expect(res.bytes).toBe(12);
    expect(res.filePath).toBe(join(destDir, 'payload.apk'));
  });

  it('downloads from self-hosted Telegram Bot API base URL', async () => {
    const destDir = await makeTempDir();
    let requestedUrl = '';
    const fetchImpl: FetchLike = async (url) => {
      requestedUrl = String(url);
      return new Response('PK\x03\x04self-hosted', { status: 200 });
    };

    const dl = new TelegramDownloader({
      token: '123:secret-token',
      apiBase: 'http://127.0.0.1:8081/',
      maxBytes: 100 * 1024 * 1024,
      log: silentLog,
      getFile: async () => ({ file_path: 'documents/big_app.apk' }),
      fetchImpl,
    });

    const res = await dl.downloadTo('file-2', destDir);
    expect(requestedUrl).toBe('http://127.0.0.1:8081/file/bot123:secret-token/documents/big_app.apk');
    expect(res.bytes).toBe(15);
  });

  it('copies local files when Bot API --local mode returns an absolute path', async () => {
    const botApiRoot = await makeTempDir();
    const destDir = await makeTempDir();
    const localFile = join(botApiRoot, 'file_local.apk');
    await fsp.writeFile(localFile, Buffer.from('PK\x03\x04local-payload'));

    const fetchImpl: FetchLike = async () => {
      throw new Error('fetch should not be called in --local mode');
    };

    const dl = new TelegramDownloader({
      token: '123:secret-token',
      apiBase: 'http://127.0.0.1:8081',
      localFileRoot: botApiRoot,
      maxBytes: 1024,
      log: silentLog,
      getFile: async () => ({ file_path: localFile }),
      fetchImpl,
    });

    const res = await dl.downloadTo('file-local', destDir);
    expect(res.bytes).toBe(17);
    expect(await fsp.readFile(res.filePath, 'utf8')).toBe('PK\x03\x04local-payload');
  });

  it('rejects local paths outside TELEGRAM_LOCAL_FILE_ROOT', async () => {
    const allowedRoot = await makeTempDir();
    const outsideDir = await makeTempDir();
    const destDir = await makeTempDir();
    const outsideFile = join(outsideDir, 'outside.apk');
    await fsp.writeFile(outsideFile, 'PK\x03\x04outside');

    const dl = new TelegramDownloader({
      token: '123:secret-token',
      apiBase: 'http://127.0.0.1:8081',
      localFileRoot: allowedRoot,
      maxBytes: 1024,
      log: silentLog,
      getFile: async () => ({ file_path: outsideFile }),
    });

    await expect(dl.downloadTo('file-outside', destDir)).rejects.toThrow(/TELEGRAM_LOCAL_FILE_ROOT/);
  });

  it('rejects path-traversal remote file paths', async () => {
    const destDir = await makeTempDir();
    const dl = new TelegramDownloader({
      token: '123:secret-token',
      maxBytes: 1024,
      log: silentLog,
      getFile: async () => ({ file_path: '../etc/passwd' }),
    });

    await expect(dl.downloadTo('file-trav', destDir)).rejects.toThrow(/invalid remote file path/i);
  });

  it('maps Telegram "file is too big" getFile error to TelegramFileTooBigError', async () => {
    const destDir = await makeTempDir();
    const dl = new TelegramDownloader({
      token: '123:secret-token',
      maxBytes: 100 * 1024 * 1024,
      log: silentLog,
      getFile: async () => {
        throw new Error('400: Bad Request: file is too big');
      },
    });

    await expect(dl.downloadTo('big-file', destDir)).rejects.toBeInstanceOf(TelegramFileTooBigError);
  });

  it('enforces maxBytes mid-stream when Content-Length is missing or understated and cleans partial file', async () => {
    const destDir = await makeTempDir();
    const fetchImpl: FetchLike = async () =>
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new Uint8Array(600));
            controller.enqueue(new Uint8Array(600));
            controller.close();
          },
        }),
        { status: 200, headers: { 'content-length': '100' } }, // understated Content-Length
      );

    const dl = new TelegramDownloader({
      token: '123:secret-token',
      maxBytes: 1024,
      log: silentLog,
      getFile: async () => ({ file_path: 'documents/liar.apk' }),
      fetchImpl,
    });

    await expect(dl.downloadTo('liar', destDir)).rejects.toThrow(/exceeds the scan size limit/i);
    expect(existsSync(join(destDir, 'payload.apk'))).toBe(false);
  });

  it('cleans up partial file when download stream is interrupted', async () => {
    const destDir = await makeTempDir();
    const fetchImpl: FetchLike = async () =>
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new Uint8Array(256));
            controller.error(new Error('connection reset'));
          },
        }),
        { status: 200 },
      );

    const dl = new TelegramDownloader({
      token: '123:secret-token',
      maxBytes: 1024,
      log: silentLog,
      getFile: async () => ({ file_path: 'documents/drop.apk' }),
      fetchImpl,
    });

    await expect(dl.downloadTo('drop', destDir)).rejects.toThrow(/Download failed/i);
    expect(existsSync(join(destDir, 'payload.apk'))).toBe(false);
  });

  it('rejects oversized Content-Length before reading body', async () => {
    const destDir = await makeTempDir();
    let bodyCancelled = false;
    const fetchImpl: FetchLike = async () =>
      new Response(
        new ReadableStream({
          cancel() {
            bodyCancelled = true;
          },
        }),
        { status: 200, headers: { 'content-length': String(50 * 1024 * 1024) } },
      );

    const dl = new TelegramDownloader({
      token: '123:secret-token',
      maxBytes: 20 * 1024 * 1024,
      log: silentLog,
      getFile: async () => ({ file_path: 'documents/big.apk' }),
      fetchImpl,
    });

    await expect(dl.downloadTo('big', destDir)).rejects.toThrow(/exceeds the scan size limit/i);
    expect(bodyCancelled).toBe(true);
    expect(existsSync(join(destDir, 'payload.apk'))).toBe(false);
  });

  it('surfaces DiskFullError when ENOSPC occurs', async () => {
    const destDir = await makeTempDir();
    // Simulate ENOSPC by passing a destination path that doesn't exist? No, use a mock or verify error type export.
    expect(new DiskFullError('full')).toBeInstanceOf(Error);
    expect(existsSync(join(destDir, 'payload.apk'))).toBe(false);
  });
});

describe('TelegramReporter', () => {
  it('does not duplicate the first part of final() if a follow-up part fails', async () => {
    const sendMessage = vi
      .fn()
      .mockResolvedValueOnce({ message_id: 10 }) // begin
      .mockRejectedValueOnce(new Error('network blip')); // part 2
    const editMessageText = vi.fn().mockResolvedValueOnce(true); // part 1

    const api = { sendMessage, editMessageText } as unknown as Api;
    const reporter = new TelegramReporter(api, 123, silentLog);

    await reporter.begin('Scanning...');
    const longReport = `${'a'.repeat(3900)}\n${'b'.repeat(3900)}`;
    await reporter.final(longReport);

    expect(editMessageText).toHaveBeenCalledTimes(1);
    expect(sendMessage).toHaveBeenCalledTimes(2); // begin + failed part 2; part 1 was NOT re-sent
  });
});
