import { defineConfig } from '@playwright/test';

export default defineConfig({
    testDir: './tests',
    workers: 1,
    use: { baseURL: 'http://127.0.0.1:5187' },
    webServer: [
        { command: 'python3 tests/test-relay.py', url: 'http://127.0.0.1:8187' },
        { command: 'npm run dev -- --host 127.0.0.1 --port 5187 --strictPort',
          env: { VITE_SERVER_URL: 'http://127.0.0.1:8187' }, url: 'http://127.0.0.1:5187' },
    ],
});
