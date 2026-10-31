/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    "./src/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        carbon: '#09090b',
        terminal: '#0c0c0e',
        zincborder: '#27272a'
      }
    },
  },
  plugins: [],
}
