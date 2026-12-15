import type { Config } from 'tailwindcss';

const config: Config = {
  darkMode: ['class'],
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        background: 'rgb(var(--ds-bg) / <alpha-value>)',
        surface: 'rgb(var(--ds-surface) / <alpha-value>)',
        card: 'rgb(var(--ds-card) / <alpha-value>)',
        border: 'rgb(var(--ds-border) / <alpha-value>)',
        accent: {
          DEFAULT: '#3B82F6',
          foreground: '#F8FAFC',
        },
        success: '#22C55E',
        warning: '#F59E0B',
        critical: '#EF4444',
        foreground: 'rgb(var(--ds-fg) / <alpha-value>)',
        muted: {
          DEFAULT: 'rgb(var(--ds-muted) / <alpha-value>)',
          foreground: 'rgb(var(--ds-muted-fg) / <alpha-value>)',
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
