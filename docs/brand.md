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

## Marks before words

The pages began as the [mockups](../design/README.md). Since 10 December
2026 they say a thing by its shape first and use words only where a shape
cannot.

- **A state is a mark.** A filled green dot is connected now and a hollow
  dot is not. Beside it, how long ago in short:
  "now", "4 min ago", "3 h ago", "2 days ago"
  (`TestTheDevicesPageShowsEachDevicesStateAsMarks`,
  `TestADeviceRowSaysHowLongAgoInShort`).
- **Places and groups are chips.** Each place's chip carries its kind's
  icon, and each group's carries the people icon. A device shows two places
  and a "+N" chip, which names the rest on hover and to screen readers
  (`TestADeviceRowShowsTwoPlacesAndCountsTheRest`). A group shows the
  places it opens (`TestThePeoplePageListsPeopleAndGroups`), and a place
  shows the groups that open it
  (`TestThePlacesPageShowsTheCeilingAndThePlaces`).
- **Nothing is a dashed chip.** "Nothing", "No group" and "No place yet"
  are drawn with a dashed edge, so an empty cell reads as empty at a
  glance. A device's "Nothing" says why on hover and to screen readers
  (`TestTheDevicesPageShowsEachDevicesStateAsMarks`,
  `TestTheDevicesPageSaysWhenEachDeviceEnds`).
- **An admin's device wears the shield.** Its tile is Borte blue with the
  shield its list's heading shows, and screen readers hear "an admin's device"
  (`TestTheDevicesPageShowsEachDevicesStateAsMarks`).
- **A date carries a clock.** An end date is a blue pill with a clock;
  "No end" is a plain pill (`TestThePeoplePageListsPeopleAndGroups`).
- **An admin's sign-in is a mark too.** On the gate's page each admin's
  row says "Signed in" by a green dot when they are now, by a hollow one
  with how long ago when they were, "Never signed in", or "Sign-in closed"
  in red after wrong codes; their recovery codes are ten marks, filled for
  each one left, amber from three left and red at none
  (`TestTheGatesPageShowsEachAdminsSignInAndCodesAsMarks`).
- **A certificate's life is a bar.** Under the card's title, the part of
  its life left shortens towards its end, in the card's colour, beside how
  many days are left. Who issued it and whether Borte renews it are chips
  (`TestTheCertificatesBarSaysHowMuchOfItsLifeIsLeft`,
  `TestTheCertificateCardSaysWhereItCameFromAndWhatComesNext`).
- **The port stands apart.** The one UDP port the internet sees is a blue
  pill, among the gate's facts and over the door on "Who can reach what"
  (`TestTheGatesPageSaysWhatTheInternetSees`,
  `TestWhoCanReachWhatDrawsEachPersonThroughTheDoor`).
- **A record's kind is its tile; its outcome is a mark.** In the audit log
  each record's tile carries its kind's icon, named on hover and to screen
  readers. A refusal or a failure keeps that icon, wears a red or amber
  mark at the tile's corner and a stripe at the row's edge, and only it is
  said in a word. Where a record was done and its hash each sit by an icon
  (`TestTheAuditLogShowsTheNewestRecordsAndTheWholeChain`).
- **Counts are ways in.** Under "Who can reach what", how many people,
  devices and places there are, each a link to its page, with the devices
  connected now as a green mark
  (`TestWhoCanReachWhatDrawsEachPersonThroughTheDoor`).
- **The sign-in page shows the device as Devices does:** an admin's with
  the shield, and one that signs no one in barred in red
  (`TestAnAdminSignsInFromTheirDeviceIntoAStrictCookie`,
  `TestOnlyAnAdminDeviceSignsAnyoneIn`).
- **A mark holds still.** A lit tile, its dot and the unlock page's tunnel
  do not move: the tunnel is two lines of dashes, one each side of its
  lock, each drawn from the lock outwards so the two sides mirror each
  other, and its colours alone say how the device stands: blue up to the
  lock and grey after it while locked, amber while wrong codes wait, green
  on both sides once open
  (`TestBrowserATunnelThatIsOnIsLit`,
  `TestBrowserTheTunnelsDashesHoldStillAndMirror`).

## Icon and wordmark

- **Wordmark:** `borte.` in lower case with the stop in Borte blue; Schibsted
  Grotesk at weight 750, letter-spacing -0.04em, served by Borte itself.
- **Tab icon** ([web/borte-icon.svg](../web/borte-icon.svg)): 32×32, `rx="7"`,
  `#16181d`; the letter in `#f0f0f2` and the stop in `#8fb0ff`, two paths and
  nothing else (`TestIconIsTheSquareTheLetterAndTheStop`).
- **The page's foot** draws both names as their marks, at the line's size:
  "by denyfirst." as the organisation's, "deny" and the stop in its red and
  "first" in ink, and "borte." in the sentence beside it as Borte's, its stop
  in Borte blue and passed over by screen readers
  (`TestTheMenusFootIsOneColumnAndThePageEndsWithTheMaker`).

The letter is interim: it is Schibsted Grotesk's `p`, from Porch's icon,
mirrored top to bottom. In this typeface `b` and `p` share their construction,
but the font's own `b` outline replaces it once a glyph tool exists. At 16 px
the `b` beside Porch's `p` reads as a mirror image; the stop's colour tells
them apart.
