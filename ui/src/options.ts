// Choices that several pages offer.
import type { BlockMode, LogMode } from './api.gen.ts';

export const BLOCK_MODES: [BlockMode, string][] = [
  ['null', '0.0.0.0 and :: (recommended)'],
  ['nxdomain', 'No such name'],
  ['nodata', 'An empty answer'],
  ['refused', 'A refusal'],
  ['address', 'Addresses of your choice'],
];

export const LOG_MODES: [LogMode, string][] = [
  ['all', 'All'],
  ['blocked', 'Only blocked ones'],
  ['off', 'None'],
];
