/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./popup/popup.html", "./popup/manage.html", "./popup/app.js", "./popup/popup.js"],
  theme: {
    extend: {
      fontFamily: {
        display: ["Trebuchet MS", "Gill Sans", "Segoe UI", "sans-serif"],
        mono: ["Lucida Console", "Monaco", "monospace"]
      }
    }
  },
  plugins: []
};
