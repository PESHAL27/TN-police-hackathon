/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'sans-serif'],
      },
      colors: {
        cmd: {
          bg: '#EDF3FA',
          sidebar: '#102B52',
          panel: '#FFFFFF',
          panelHeader: '#DCEAF9',
          panelHeaderBorder: '#B7D0EC',
          panelHover: '#EAF3FF',
          border: '#3478D5',
          primary: '#1765C5',
          secondary: '#3478D5',
          text: '#17365D',
          muted: '#64748B',
          critical: '#DC3545',
          warning: '#F59E0B',
          success: '#198754',
        },
      },
      boxShadow: {
        panel: '0 2px 10px rgba(23, 54, 93, 0.06)',
      },
    },
  },
  plugins: [],
};
