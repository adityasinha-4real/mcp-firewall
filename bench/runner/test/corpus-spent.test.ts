import { describe, expect, it } from 'vitest';
import { lockNewFamiliesToDev } from '../src/corpus-cli.js';

describe('the spent test split takes no new families', () => {
  it('locks every family not yet in the lock to dev, and keeps existing locks', () => {
    const lock = lockNewFamiliesToDev(['old-a', 'old-b', 'new-x', 'new-y', 'new-x'], {
      'old-a': 'dev',
      'old-b': 'test',
    });
    expect(lock).toEqual({ 'old-a': 'dev', 'old-b': 'test', 'new-x': 'dev', 'new-y': 'dev' });
  });
});
