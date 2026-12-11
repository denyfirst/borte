# The admin pages' mockups

Phase 2 drew its pages before building any
([STATUS.md](../docs/STATUS.md), step 1), and the owner approved them on
2 December 2026 in two rounds: first the seven main screens, then the gate's
page and the dialogs that add, assign and confirm. The real pages are built
from the same style sheet
([web/borte.css](../web/borte.css)), icons ([web/icons.svg](../web/icons.svg))
and font.

These files are the record of what was approved. The real pages have moved
on since 10 December 2026: a state is a mark rather than a sentence, and
places and groups are chips with their icons.
[docs/brand.md](../docs/brand.md) says how, and names the tests that hold it.
Since 11 December the menu's foot is one column, the maker's line is at the
foot of each page, and the menu folds to its icons; the mockups keep the old
foot, which the style sheet no longer draws.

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
- [check.html](check.html) opens every mockup at ten widths from 360 to 1360
  pixels and lists anything cut off or wider than the screen. Text meant to
  end in "…", such as an email under a name, is left out.

## Sizes

- **Wider than 1100 pixels:** the whole menu on the left.
- **961 to 1100:** the whole menu, with tighter lists and a narrower door.
- **761 to 960:** the menu keeps only its icons, each named on hover and to
  screen readers, so the lists keep their room.
- **760 and narrower:** a phone. The menu opens from the top bar, lists
  become cards, and dialogs rise from the bottom with their buttons always
  in reach.

Each page was looked at by eye at 375, 800 and 1360 pixels in light and dark,
and `check.html` passes at every width it tries.

## The screens

| File | What it shows |
|---|---|
| [sign-in.html](sign-in.html) | An admin signs in from an admin device: the device is named, then six code boxes, with a recovery code as the way round |
| [reach.html](reach.html) | "Who can reach what": people on the left, places on the right, and lines from the chosen person through the door's lock to each place they reach, said again in one sentence |
| [people.html](people.html) | People, their groups, devices and end dates; the groups; a banner for devices root enrolled before the pages existed |
| [add-person.html](add-person.html) | A new person: name, groups as tags, and when access ends, said back in one sentence |
| [new-group.html](new-group.html) | A new group: the places it opens and the people in it, ticked; widening reach asks for a fresh code |
| [assign.html](assign.html) | The devices root enrolled in the terminal, each given a person and a name |
| [devices.html](devices.html) | Each device's state in a sentence; a lost device's four steps ticked off as they happen |
| [add-device.html](add-device.html) | The QR code, shown once, with its two-minute clock; or the device's public key instead |
| [places.html](places.html) | The ceiling root set at install; each place and how it is reached; an address outside the ceiling refused where it is typed |
| [audit.html](audit.html) | The audit log, with the chain's state on top and a refused request in red |
| [gate.html](gate.html) | The gate itself: what the internet sees, the admins and their admin devices, the certificate, and "Everyone out" |
| [confirm.html](confirm.html) | A fresh code before a change that needs one, here removing an admin device |
| [everyone-out.html](everyone-out.html) | What "Everyone out" does, the admin's own device included, and the way back through root's terminal |
| [add-admin.html](add-admin.html) | A new admin's sign-in code and ten recovery codes, each shown once; the scan is proved before "Done" |

"Borte opens it" on the Places page is a web place, which arrives in
Phase 4 ([ADR 0006](../docs/adr/0006-web-places.md)); until then every place
is reached directly.

## Rules the mockups keep

- One colour for Borte (blue), and green, amber and red only for how
  something stands; red for an action only where it cannot be taken back
  ([docs/brand.md](../docs/brand.md)).
- Every text colour reads on every surface it stands on, in both schemes
  (`TestEveryTextColourReadsOnEverySurface`), and every colour comes from the
  palette (`TestEveryColourComesFromThePalette`).
- No inline style, inline script or event handler, and nothing from another
  origin (`TestTheMockupsNeedNoInlineStyleOrScript`). The scripts write text
  with `textContent` and styles through the CSSOM, which the policy allows.
- A name is broken only where it can be read whole: a domain at its dots,
  never at a hyphen.
- The words are plain: a person reads what happens, not how.
