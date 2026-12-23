// Tailwind build for Waypoint (npm run build:css). Scans every place class
// names appear — templates, inline JS in templates, Python form widgets and
// static JS — so classes used anywhere end up in tracker/static/css/app.css.
module.exports = {
  content: [
    './templates/**/*.html',
    './tracker/templates/**/*.html',
    './tracker/**/*.py',
    './tracker/static/js/**/*.js',
    '!./tracker/tests/**',   // test strings must not change the CSS
  ],
  theme: {
    extend: {
      colors: {
        brand: { DEFAULT: '#6366f1', dark: '#4f46e5', light: '#e0e7ff' },
      },
    },
  },
};
