# Brand marks

Canonical marks for the Aegis ecosystem documentation and UI.

| File | Product | Source of truth in app |
|---|---|---|
| `aegis-mark.svg` | Aegis Security Console | `frontend/public/favicon.svg` |
| `kraken-mark.svg` | Kraken deception & analysis | `services/kraken/app/static/favicon.svg` |

Both marks use a 64×64 view box with a `#0b1220` rounded tile, so they stay legible on light and dark pages. Use them at 48–96 px in README and documentation headers, and keep the SVG (not a PNG) for print and retina.

The applications ship matching `favicon.ico`, PNG fallbacks (16/32), `apple-touch-icon.png`, and a `site.webmanifest` generated from these two SVGs. If a mark changes, update both the app source and the copy in this folder.
