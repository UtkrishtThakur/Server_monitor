/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        ivory: '#F8F7F4',
        charcoal: '#161616',
        navy: '#1E3A5F',
        'navy-muted': '#243B53',
      },
    },
  },
  plugins: [],
}
