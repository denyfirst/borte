# The admin pages' mockups

Phase 2 drew its pages before building any
([STATUS.md](../docs/STATUS.md), step 1), and the owner approved these on
2 December 2026. The real pages are built from the same style sheet
([web/borte.css](../web/borte.css)), icons ([web/icons.svg](../web/icons.svg))
and font, so they look as these do.

## Looking at them

From the repository's root:

```sh
go run design/serve.go
```

Then open <http://localhost:4190/design/reach.html> and follow the menu. The
server listens on this computer only and sends the Content Security Policy
the pages will have ([ADR 0007](../docs/adr/0007-admin-pages-and-sign-in.md)),
so a mockup that needed an inline style or script would break here first.

- `?theme=light` or `?theme=dark` chooses a scheme; without it the page
  follows the system, and the switch at the bottom of the menu changes it.
- `?still` stops the animations, for screenshots.
- `frame.html?p=people&h=2150` shows a page at a phone's 390 pixels, light
  and dark side by side.

Each page was checked at 390, 800, 1024 and 1360 pixels wide, in light and
dark.

## The screens

| File | What it shows |
|---|---|
| [sign-in.html](sign-in.html) | An admin signs in from an admin device: the device is named, then six code boxes, with a recovery code as the way round |
| [reach.html](reach.html) | "Who can reach what": people on the left, places on the right, and lines from the chosen person through the door's lock to each place they reach, said again in one sentence |
| [people.html](people.html) | People, their groups, devices and end dates; the groups; a banner for devices root enrolled before the pages existed |
| [devices.html](devices.html) | Each device's state in a sentence; a lost device's four steps ticked off as they happen |
| [add-device.html](add-device.html) | The QR code, shown once, with its two-minute clock; or the device's public key instead |
| [places.html](places.html) | The ceiling root set at install; each place and how it is reached; an address outside the ceiling refused where it is typed |
| [audit.html](audit.html) | The audit log, with the chain's state on top and a refused request in red |

"Borte opens it" on the Places page is a web place, which arrives in
Phase 4 ([ADR 0006](../docs/adr/0006-web-places.md)); until then every place
is reached directly.

## Rules the mockups keep

- One colour for Borte (blue), and green, amber and red only for how
  something stands ([docs/brand.md](../docs/brand.md)).
- Every text colour reads on every surface it stands on, in both schemes
  (`TestEveryTextColourReadsOnEverySurface`).
- No inline style, inline script or event handler, and nothing from another
  origin (`TestTheMockupsNeedNoInlineStyleOrScript`). The scripts write text
  with `textContent` and styles through the CSSOM, which the policy allows.
- The words are plain: a person reads what happens, not how.
