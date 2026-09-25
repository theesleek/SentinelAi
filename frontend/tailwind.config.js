/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        background: 'var(--background)',
        surface: 'var(--surface)',
        surfaceHighlight: 'var(--surface-highlight)',
        border: 'var(--border)',
        foreground: 'var(--foreground)',
        primary: 'var(--primary)',
        primaryGlow: 'var(--primary-glow)',
        destructive: 'var(--destructive)',
        warning: 'var(--warning)',
        success: 'var(--success)'
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'monospace'],
      },
      backgroundImage: {
        'grid-pattern': "var(--grid-pattern)",
      }
    },
  },
  plugins: [],
}
