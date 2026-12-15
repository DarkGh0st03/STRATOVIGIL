// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// ESLint flat configuration. Type-aware rules from typescript-eslint ("strictTypeChecked")
// apply to TypeScript sources; tool scripts (.mjs) get the recommended JavaScript rules
// plus type-aware checks through checkJs.
import eslint from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  {
    ignores: ['node_modules/**', 'dist/**', 'coverage/**', 'docs/**', '.tools/**'],
  },
  eslint.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  {
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    linterOptions: {
      reportUnusedDisableDirectives: 'error',
    },
    rules: {
      // Imports must be explicit about type-only usage (works with verbatimModuleSyntax).
      '@typescript-eslint/consistent-type-imports': 'error',
      // Untrusted data must never be evaluated as code.
      'no-eval': 'error',
      'no-new-func': 'error',
      'no-implied-eval': 'off',
      '@typescript-eslint/no-implied-eval': 'error',
      // Prototype-pollution hygiene: no __proto__ access, no Object.prototype builtins on data.
      'no-proto': 'error',
      'no-prototype-builtins': 'error',
    },
  },
  {
    // Modules without I/O rights (see tools/architecture/module-rules.mjs) must not
    // reach I/O through globals either; imports are checked by check:boundaries.
    files: ['src/**/*.ts'],
    ignores: ['src/adapters/**', 'src/application/**'],
    rules: {
      'no-restricted-globals': [
        'error',
        { name: 'process', message: 'Core modules have no I/O rights; inject data through ports.' },
        { name: 'fetch', message: 'Core modules have no network access.' },
        { name: 'XMLHttpRequest', message: 'Core modules have no network access.' },
        { name: 'WebSocket', message: 'Core modules have no network access.' },
        { name: 'require', message: 'Use static ESM imports (checked by check:boundaries).' },
      ],
    },
  },
  {
    // Configuration files are not part of the TypeScript project service by default.
    files: ['eslint.config.mjs'],
    extends: [tseslint.configs.disableTypeChecked],
  },
);
