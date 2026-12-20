/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        coral: {
          DEFAULT: '#FF8066',
          soft: '#FFE6E0',
          deep: '#E85A3F',
        },
        lagoon: {
          DEFAULT: '#32CDB5',
          soft: '#DFF8F3',
          deep: '#1CA590',
        },
        orchid: {
          DEFAULT: '#9275F5',
          soft: '#EEE9FE',
          deep: '#6E4EE0',
        },
        mango: {
          DEFAULT: '#FFD36E',
          soft: '#FFF5DA',
          deep: '#D99B1E',
        },
        jade: {
          DEFAULT: '#A8E6CF',
          soft: '#E6F9F2',
          deep: '#3CA47E',
        },
        ivory: {
          DEFAULT: '#FFF4E8',
          light: '#FFF9F2',
          warm: '#FCEBD8',
        },
        ink: {
          DEFAULT: '#2A2338',
          muted: '#6C627C',
          soft: '#948BA2',
        },
      },
      fontFamily: {
        sans: ['"Plus Jakarta Sans"', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'monospace'],
      },
      boxShadow: {
        card: '0 8px 30px -12px rgba(74, 52, 92, 0.12), 0 2px 6px rgba(255, 128, 102, 0.05)',
        soft: '0 4px 18px -6px rgba(74, 52, 92, 0.10)',
        glow: '0 10px 28px -8px rgba(146, 117, 245, 0.32)',
      },
    },
  },
  plugins: [],
};
