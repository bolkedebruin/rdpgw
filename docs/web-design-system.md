# Web page design system

This page gives the design rules of the rdpgw web page: the rules and their sources, the tokens, the components, the layout, the accessibility checks and the words.
Read it before you change `style.css`, `index.html` or `app.js`.

The source of truth for all values is [style.css](https://github.com/bolkedebruin/rdpgw/blob/master/cmd/rdpgw/templates/style.css).
To see each component in each state, open [preview.html](https://github.com/bolkedebruin/rdpgw/blob/master/cmd/rdpgw/templates/preview.html) in a browser.
The preview page uses the real `style.css` and needs no build step.

## Sources

Each rule on this page follows one of three sources:

- **HIG:** Apple's [Human Interface Guidelines](https://developer.apple.com/design/human-interface-guidelines/), for layout, hierarchy and controls.
- **WCAG:** the [Web Content Accessibility Guidelines 2.2](https://www.w3.org/TR/WCAG22/), level AA, for contrast, focus and keyboard use.
- **Smells:** the list of [UI smells](https://gist.github.com/birep/bb865b2799d3f86d55fde62d7911afbb), which is the list of what to avoid.
  The smells are numbered 1 to 8 in the order of the list: 1 eyebrows, 2 leaked copy, 3 fake status badges, 4 purple and gradients, 5 cards in cards, 6 emoji, 7 marketing copy, 8 the "tasteful" over-correction.

## Rules

| # | Rule | Source |
|---|---|---|
| R1 | The hosts are one list of plain rows with dividers. There are no cards, no tiles and no view switch | HIG [Lists and tables](https://developer.apple.com/design/human-interface-guidelines/lists-and-tables); Smells 5 |
| R2 | The page has no banner, no initials, no gradient, no shadow, no blur and no animation | Smells 4 and the rule of the motivated move |
| R3 | The colours are neutral. One flat accent colour marks the action and the focus, and nothing else | HIG [Color](https://developer.apple.com/design/human-interface-guidelines/color); Smells 4 and 8 |
| R4 | The page follows the setting of the system for light and dark. When the system has no setting, the page is light | HIG [Dark Mode](https://developer.apple.com/design/human-interface-guidelines/dark-mode) |
| R5 | The page shows the name of a host once. It shows the address only when the address is not the name. It shows the port only when the port is not 3389 | Smells 2 |
| R6 | A name is never cut. It wraps, so that it is readable on a phone | HIG [Typography](https://developer.apple.com/design/human-interface-guidelines/typography) |
| R7 | The row is the control. It has one quiet action. The row is at least 44 px high | HIG [Buttons](https://developer.apple.com/design/human-interface-guidelines/buttons); WCAG 2.5.8 Target Size (Minimum) |
| R8 | Each control has a visible focus and works with the keyboard alone | WCAG 2.1.1 Keyboard; 2.4.7 Focus Visible |
| R9 | Text has a contrast of at least 4.5 to 1. An icon or the border of a component has at least 3 to 1 | WCAG 1.4.3 Contrast (Minimum); 1.4.11 Non-text Contrast |
| R10 | Colour is never the only sign of a state. The text says it | WCAG 1.4.1 Use of Color; HIG [Accessibility](https://developer.apple.com/design/human-interface-guidelines/accessibility) |
| R11 | The page shows no progress that it cannot measure. A busy row says so in words | HIG [Progress indicators](https://developer.apple.com/design/human-interface-guidelines/progress-indicators); Smells 3 |
| R12 | A result or an error is announced to a screen reader | WCAG 4.1.3 Status Messages |
| R13 | The text is plain. It describes the task of the user and not the program. It has no marketing words and no emoji | HIG [Writing](https://developer.apple.com/design/human-interface-guidelines/writing); Smells 2, 6 and 7 |
| R14 | The page has nothing that has no function: no tab, no subtitle, no theme button, no status badge | Smells 1, 3 and the rule of the motivated move |

## Tokens

A token is a CSS custom property on `:root`. A rule in `style.css` uses a token and does not write the value again.
To change a value, change the token.
A test checks this for colour, spacing, font size and shadow.

### Colour

The page has a light set and a dark set (rules R3 and R4).
The dark set applies when the system asks for the dark scheme (`prefers-color-scheme: dark`).
`color-scheme: light dark` makes the browser draw its own controls and scroll bars in the same scheme.

| Token | Light | Dark | Use |
|---|---|---|---|
| `--background` | `oklch(1 0 0)` | `oklch(0.18 0 0)` | Page background |
| `--foreground` | `oklch(0.2 0 0)` | `oklch(0.96 0 0)` | Main text |
| `--muted-foreground` | `oklch(0.45 0 0)` | `oklch(0.72 0 0)` | Secondary text: the address, the user name, a busy action |
| `--separator` | `oklch(0.9 0 0)` | `oklch(0.3 0 0)` | Dividers between rows and under the header |
| `--hover` | `oklch(0.96 0 0)` | `oklch(0.23 0 0)` | Background of a row under the pointer |
| `--accent` | `oklch(0.5 0.19 258)` | `oklch(0.72 0.14 255)` | The action word, the focus ring, the border of a message |
| `--destructive` | `oklch(0.5 0.2 27)` | `oklch(0.75 0.17 25)` | The border of an error message |

The accent is used for the action and for the focus. It is not used for decoration.
A divider only separates rows. The row is identified by its text, so a divider does not need a contrast of 3 to 1.

### Type

The font is the system font stack, which is San Francisco on Apple systems. The page loads no font file.

| Token | Value | Use |
|---|---|---|
| `--text-sm` | `0.875rem` | Address, user name |
| `--text-base` | `1rem` | Body text, host name, action |
| `--text-lg` | `1.25rem` | Logo text |
| `--text-xl` | `1.5rem` | Page title |

The weight is 600 for the page title, the logo and the action word. All other text has the normal weight.

### Spacing

| Token | Value |
|---|---|
| `--space-1` | `0.25rem` |
| `--space-2` | `0.5rem` |
| `--space-3` | `1rem` |
| `--space-4` | `1.5rem` |
| `--space-5` | `2rem` |

Use a spacing token for each `padding`, `margin` and `gap`.

### Sizes

| Token | Value | Use |
|---|---|---|
| `--row-height` | `2.75rem` (44 px) | Minimum height of a host row |
| `--content-width` | `40rem` | Maximum width of the content |
| `--logo-height` | `2rem` | Height of the logo |
| `--focus-width` | `2px` | Width of the focus ring |

There is no radius token and no shadow token. The page has no rounded box and no elevation.

## Components

### Header

Use the header once, at the top of the page. It has the logo on the left and the name of the signed-in user on the right.
The logo image has an empty `alt` attribute, because the text next to it gives the name. The header has a divider under it.

### Host row

Use one host row for each RDP host. The row is a `button` inside a list item.
It has the name on the left and the word `Connect` on the right.
The address is a second line under the name. Show it only when it is not the name.
The page removes the port `3389` from a name and from an address. It keeps any other port.

| State | Look |
|---|---|
| Normal | Transparent background. The action is in `--accent` |
| Hover | `--hover` background |
| Focus | A ring of `--focus-width` in `--accent`, drawn inside the row so that nothing cuts it |
| Busy | The row is disabled, has `aria-busy`, and the action says `Preparing…` in `--muted-foreground`. The pointer is the progress pointer |

The text of the name and the address comes from the host list. Set it with `textContent`. Never build it as HTML.
The page does not show the `description` field of the host list. Today it only repeats the name.

### Empty state

When the host list is empty, the list shows one row of `--muted-foreground` text: `No servers are available.`

### Message

Use a message for the result of an action. Show one message at a time, above the list.
The text says what happened. The border at the left only adds to it.

| Type | Border | Role | Use |
|---|---|---|---|
| Status | `--accent` | `status` | The page prepares the file, or the file is downloaded |
| Error | `--destructive` | `alert` | An action failed. Say what failed and what to do |

### Built-in page

rdpgw shows a built-in page when it cannot read `index.html`.
It repeats the colour tokens of `style.css`, and a test checks that the values are the same.
It has the same list of rows, with the same rules.

## Layout

- The content has a maximum width of `--content-width` and is centred. The title is on the left, above the list.
- The list is one column at all widths. The rows have the full width of the content.
- The one breakpoint is 480 px. Below it, the header and the content get less padding.
- The page works at a width of 320 px without a horizontal scroll bar (WCAG 1.4.10 Reflow).

## Accessibility

| Check | Result |
|---|---|
| Contrast of text and borders | See the table below. A test fails when a pair is below its minimum |
| Keyboard | A row is a `button`. Tab moves between rows. Enter and Space connect |
| Focus | Each row has a visible ring of 2 px in `--accent`. The ring has a contrast of at least 3 to 1 |
| Touch | A row is at least 44 px high |
| Screen reader | The list is a `ul`. A status message has `role="status"`. An error has `role="alert"` |
| Zoom | The text uses `rem`. At 200 percent the names wrap and nothing is cut |

Contrast ratios. The test `TestColourContrast` calculates them from the tokens, and the minimum comes from WCAG 1.4.3 and 1.4.11.

| Pair | Minimum | Light | Dark |
|---|---|---|---|
| Text on the page | 4.5 | 18.1 | 16.7 |
| Text on a hovered row | 4.5 | 16.1 | 15.0 |
| Secondary text on the page | 4.5 | 7.4 | 7.6 |
| Secondary text on a hovered row | 4.5 | 6.6 | 6.8 |
| Action text on the page | 4.5 | 6.2 | 7.6 |
| Action text on a hovered row | 4.5 | 5.5 | 6.8 |
| Error border on the page | 3 | 6.7 | 7.6 |

The accent also draws the focus ring and the border of a status message. These use the same pair as the action text, so their contrast is at least 5.5.

## Words

- The page says "server" for an RDP host, because its readers are users and not administrators. The documentation says "RDP host" (see [STYLE.md](STYLE.md#terms)).
- The action says `Connect`. While it works, it says `Preparing…`.
- An error says what failed and what to do: `Failed to download RDP file. Please try again.`
- Write "sign in", not "log in".
- Do not use words that sell the page. Do not explain how the page works inside.

## Check of each screen

The table is the checklist of the smells list. Each screen passes each check.

| Check | Host list | Busy row and message | Empty state | Built-in page |
|---|---|---|---|---|
| Motivation: no decoration without a function | Pass | Pass | Pass | Pass |
| Eyebrows: no small label above a title | Pass | Pass | Pass | Pass |
| Telemetry: no badge for a normal state | Pass | Pass | Pass | Pass |
| Leakage: no text about the build or the program | Pass | Pass | Pass | Pass |
| Copy voice: plain words | Pass | Pass | Pass | Pass |
| Containers: spacing and dividers, not boxes | Pass | Pass | Pass | Pass |
| Iconography: no emoji, no decorative icon | Pass | Pass | Pass | Pass |

## What this page removed

The page before this change broke some of the rules. This change fixes them.

| Before | Rule | Now |
|---|---|---|
| The built-in page had a purple gradient and `#667eea` | R2, R3 | It uses the tokens and has no gradient. It also calls `/api/v1/hosts`. Before, it called `/api/hosts`, which does not exist, and it built the cards from the host text with `innerHTML` |
| `Theme` in `web.go` and `config-example.json` had four colours that no code read | R3 | Removed |
| Each card showed the host name three times: as the name, in the description and in the button | R5 | The row shows the name once |
| The progress bar filled in 2 seconds and did not show real progress | R11 | Removed. The row says `Preparing…` |
| Cards in a container card, with shadows and a hover lift | R1, R2 | One list of rows |
| A round avatar with the initials of the user | R2, R14 | The user name |
| The border of a card had a contrast of 1.3 to 1 and the error text had 4.4 to 1 | R9 | Checked by a test |
| The scroll bar was white with a low opacity, which is not visible on a light page | R2, R9 | Removed. The browser draws its own |
| The page had no focus style of its own | R8 | A ring in `--accent` |

## Related pages

- [RDP file templates and the web page](rdp-file-templates.md#change-the-web-page)
- [Documentation style](STYLE.md)
