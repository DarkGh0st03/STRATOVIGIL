// SPDX-License-Identifier: AGPL-3.0-or-later
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    environment: 'node',
    // Tests must not depend on execution order or shared global state.
    sequence: { shuffle: false },
    restoreMocks: true,
    // Fail on tests that are accidentally left focused or empty.
    allowOnly: false,
    passWithNoTests: false,
  },
});
