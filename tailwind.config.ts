import type { Config } from 'tailwindcss';

const config: Config = {
  darkMode: ['class'],
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        background: '#0B0F19',
        surface: '#111827',
        card: '#151D2E',
        border: '#263247',
        accent: {
          DEFAULT: '#3B82F6',
          foreground: '#F8FAFC',
        },
        success: '#22C55E',
        warning: '#F59E0B',
        critical: '#EF4444',
        foreground: '#F8FAFC',
        muted: {
          DEFAULT: '#1E293B',
          foreground: '#94A3B8',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
    },
  },
  plugins: [],
};

export default config;
