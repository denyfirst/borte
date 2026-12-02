# Borte's name, colour and icon

Decided by the owner on 29 November 2026.

## Name

**Borte**, written `borte` in commands, packages and the wordmark. *Börte* is
Mongolian for "blue-grey"; *Börte Chino*, the "blue-grey wolf", is the
ancestor in the Mongol origin story. A wolf at the door suits a door. In
Norwegian *borte* means "gone": what Borte does to an organisation's services,
as far as the internet can tell.

## Colour: Borte blue

One colour per product, used only for controls, links and the wordmark's
stop. Green, amber and red stay the verdict colours; the organisation's red
stays the denyfirst credit's.

| Product | Colour | Hue |
|---|---|---|
| denyfirst | red `#c42b3a` | ~354° |
| Porch | violet `#6b3fc4` | ~260° |
| Keybash | signal cyan `#0e7490` | ~193° |
| Rootwell | graphite `#30353d` | neutral |
| Mohur | seal gold `#8a5a00` / `#f2b544` | ~40° |
| **Borte** | **cobalt blue `#2453c7` / `#8fb0ff`** | **~222°** |

The widest free gap in the family lies between Keybash's cyan and Porch's
violet; Borte blue sits in it, 29° from one and 38° from the other, and far
from every verdict colour.

| Token | Light | Dark | Contrast (WCAG) |
|---|---|---|---|
| `--tool`, `--stop` | `#2453c7` | `#8fb0ff` | 6.18:1 and 9.10:1 on the paper; 5.86:1 and 7.54:1 on the blue wash |
| `--accent` (buttons) | `#2453c7` | `#2f5fd0` | white text 6.69:1 and 5.72:1 |
| `--accent-hover` | `#1a3f99` | `#3563d6` | white text 9.48:1 and 5.37:1 |
| `--link` | `#1f4fb5` | `#93b4ff` | 6.82:1 and 9.46:1 on the paper; 6.46:1 and 7.85:1 on the blue wash |
| `--on-accent` | `#ffffff` | `#ffffff` | — |

Borte's paper is `#f4f6f9` in light and `#0b0d11` in dark, and the blue wash
behind the current place is `#eaf0fd` and `#16203a`
([web/borte.css](../web/borte.css)). Tests read that file:

- `TestEveryTextColourReadsOnEverySurface` holds every text colour against
  every surface it stands on, in both schemes, at WCAG's 4.5:1.
- `TestBorteBlueIsTheOneBrandNames` holds the values in this table.
- `TestBorteBlueStaysApartFromTheVerdicts` keeps the verdict colours and the
  denyfirst red at the family's values, with Borte blue at least 60° of hue
  from each.
- `TestBothDarkBlocksAreTheSame` and `TestEveryColourHasADarkValue` keep the
  system's dark and a chosen dark identical and complete.

The pages look as the [mockups](../design/README.md) show.

## Icon and wordmark

- **Wordmark:** `borte.` in lower case with the stop in Borte blue; Schibsted
  Grotesk at weight 750, letter-spacing -0.04em, served by Borte itself.
- **Tab icon** ([web/borte-icon.svg](../web/borte-icon.svg)): 32×32, `rx="7"`,
  `#16181d`; the letter in `#f0f0f2` and the stop in `#8fb0ff`, two paths and
  nothing else (`TestIconIsTheSquareTheLetterAndTheStop`).

The letter is interim: it is Schibsted Grotesk's `p`, from Porch's icon,
mirrored top to bottom. In this typeface `b` and `p` share their construction,
but the font's own `b` outline replaces it once a glyph tool exists. At 16 px
the `b` beside Porch's `p` reads as a mirror image; the stop's colour tells
them apart.
