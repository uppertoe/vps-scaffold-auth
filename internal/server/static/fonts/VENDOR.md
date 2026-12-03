# Admin fonts

The admin pages are set in two typefaces under the SIL Open Font License 1.1.
They are served from this host (`GET /admin/fonts/{name}`, embedded in the
binary), so the pages make no request elsewhere and the admin
Content-Security-Policy needs only `font-src 'self'`.

| File | Typeface | Source | Version | SHA-256 |
| --- | --- | --- | --- | --- |
| `bricolage-grotesque-1.001-latin.woff2` | Bricolage Grotesque, weights 700 to 800 | github.com/ateliertriay/bricolage, commit 84745e5b96261ae5f8c6c856e262fe78d1d6efdd, `fonts/variable/BricolageGrotesque[opsz,wdth,wght].ttf` (SHA-256 413e7357809ddd12fd80a96a8a396de0e401638d4acd3cb3e37532f0472ac682); the project publishes no releases | 1.001 | 4690a9c3b47ab2cb0f28bcdd396212f635b7a12fc0c8fcf65667e4cf10172378 |
| `plus-jakarta-sans-2.071-latin.woff2` | Plus Jakarta Sans, weights 500 to 800 | github.com/tokotype/PlusJakartaSans, release 2.7.1, `PlusJakartaSans-2.7.1.zip` (SHA-256 4bfc5cdf97d750423bb3d1d40ed8e529bc92288924d9c65e18ff486acefac66c), `variable/PlusJakartaSans[wght].ttf` (SHA-256 3c9102733d96af218ea12aab89fd2c04a6d3c2bee9acf37057fc9b29139b451b) | 2.071 | 6b72f7fcad4e994966e393a7125c1c0ab11843d3ecb6530a4283d82472e4e848 |

Licences: `OFL-BricolageGrotesque.txt` and `OFL-PlusJakartaSans.txt`, copied
unchanged from the same sources. The OFL allows subsetting and embedding; the
files keep the fonts' names (neither project declares a Reserved Font Name).

## How the files were made

fontTools 4.55 (`varLib.instancer`, then `subset` to WOFF2):

- Bricolage Grotesque: wght limited to 700–800, wdth pinned at 100, opsz
  pinned at 32.
- Plus Jakarta Sans: wght limited to 500–800.
- Both subset to Google Fonts' Latin range plus the arrows the pages use:
  `U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA, U+02DC,
  U+0304, U+0308, U+0329, U+2000-206F, U+20AC, U+2122, U+2190-2193, U+2212,
  U+2215, U+FEFF, U+FFFD`, with every layout feature kept.

A new version takes a new file name, as the files are served as immutable.
