# Static landing page

The site has two pages. `index.html` is the home page: an interactive
infographic that lays out the whole product on one 16:9 screen, every block of
which opens a short description. `more.html` is the detailed page with the
sections Why, Idea, How, Diagram, Rationale, Platforms and Code and the 3D
diagram in front of the Earth; the descriptions on the home page link to it.
Both are separate from relay admission and owned HTTPS carrier behavior;
serving them does not start AEGIS. Serve this directory with an approved
static hosting process (ES modules and the dictionaries need HTTP; opened as a
local file, the pages show their English text). Do not add private access
material to page source.

## Home page (infographic)

| Path | Contents |
| --- | --- |
| `index.html` | Markup of the infographic: header, client, architecture, work cycle, traffic flow, transports, disguises, outcome; the information panel |
| `css/home-*.css` | `home-base.css` (tokens, panel frames), `home-panels.css`, `home-flow.css` (looks and the one-column phone layout), `home-desktop.css` (positions on the 1672x941 stage), `home-info.css` (information panel), `home-motion.css` (animation and highlight states) |
| `js/home-*.js` | `home-main.js` (entry), `home-layout.js` (fits the stage to the window), `home-info.js` (panel, `#info=<id>` links, keyboard), `home-data.js` (groups, Read-more targets, related blocks), `home-cycle.js` (the six-step cycle), `home-flow.js` (packets along the flow), `home-sky.js` (background), `home-downloads.js` (download buttons) |
| `img/home-icons.svg` | Icons drawn for this page, including simple generic platform marks |
| `i18n/main/` | Home page dictionaries (`en`, `es`, `ru`): block labels and a description of every block |
| `downloads.json` | Download buttons of the platform panels |

On screens at least 1100 px wide every block sits on a fixed 1672x941 stage
that is scaled to the window, so the page keeps the proportions of the layout
it was designed from; on narrower screens the same blocks flow in one column.
Every block is a button; its description opens in a side panel on the side
away from the block (a bottom sheet on phones), the address keeps
`#info=<id>`, Esc closes the panel and returns focus. Pointing at a block or
focusing it lights the blocks that belong with it (a work-cycle step, the
modules it uses and the traffic-flow steps). Motion: the work cycle steps
through its six stages, packets run along the traffic flow and flash red at
the DPI barrier while tunnel traffic passes, arrows flow, the panels breathe.
Only opacity, transforms and dash offsets are animated; the canvas background
draws at up to 30 frames per second; everything stops in a background tab,
with the pause button or under `prefers-reduced-motion`, and the page stays
complete. The page uses no library besides its own modules and the Orbitron
font.

The block labels follow the owner's reference layout word for word in
Russian, with English and Spanish translations. The descriptions say what
AEGIS really does: where a label names something the product does not do, its
description says what there is instead. Two labels that name a platform
outside the first release are kept until the owner decides; the contract
(`scripts/qa/test_landing_home.py`) lists them and fails if the list grows.

Download buttons read `downloads.json`: one or more entries per first-release
platform with a relative `href` served by this site, `size`, lowercase hex
`sha256` and `version`. An entry with an empty `href` shows an inactive
"Coming soon"; the contract rejects absolute or parent-directory links and a
file that is not in the site.

## Content and languages

The page explains the problem (what a censor on a centralized DPI path can do),
the idea (traffic that looks like a browser visiting an ordinary website), how
AEGIS approaches it, why, and the platforms it runs on (Linux, macOS, Android). Every product claim must agree with the root
[README](../README.md), the
[beta-exit register](../docs/operations/beta-exit-roadmap.md) and the documents
they cite; the change log entries `CHG-2026-11-16-LANDING-REDESIGN` and
`CHG-2026-11-16-LANDING-COPY` record the claims and their sources.

Page rule (owner decision, 16 November 2026): the page is a product page, not a
readiness report. It says what AEGIS is, for whom, how it works and why, in
affirmative words, and publishes no internal release status: no release
decision, open items, readiness or audit wording, tracking-register numbers or
test infrastructure. What is not yet measured is described as design and intent,
never as a proven result. The page names Linux, macOS and Android, the first
release platforms, and uses the word "beta" only in the hero label and the
footer. It publishes no population or infrastructure counts, no download link,
price or contact that does not exist, and no claim of DNS leak-freedom (DNS
policy item 8), undetectability, guarantees or 100 % success. It names no
project domain, address, port, fingerprint value, threshold or internal module.

Product model (owner decision, 16 November 2026): there is no central service.
AEGIS is a client and the user's own server on the user's VPS. The page says so
on the first screen, in the idea section and at diagram step 6. Profiles for
other browsers are described as planned separate modules.

Texts of the detailed page are in [i18n](i18n): `en.json`, `es.json` and `ru.json` share one key
set. `more.html` carries the English text only as the no-JavaScript and
search-engine baseline; `js/i18n.js` applies the visitor's language (`?lang=`,
then a choice saved in `localStorage` when storage is available, then
`navigator.languages`, then English). One page with dictionaries was chosen
over three static copies so that the markup, styles and scripts exist once;
the contract below fails when the English markup and `en.json` diverge. The
`hreflang` alternates are relative `?lang=` links and there is no
`rel="canonical"`: no public file of this repository states the site's
address. Both need the exact public address at publication time.

`bash scripts/test-landing-i18n-contract.sh` (stdlib Python, also run by the
CI contract sweep) runs both page contracts. For the detailed page it checks dictionary parity, the English baseline, forbidden
claims in every language, that internal readiness wording (release decision,
build-stage notes, audit results, register numbers, test infrastructure) and
unreleased platforms do not return to the dictionaries, the markup or this
README, that the menus carry no duplicate links, that a
carrier still in development is never described as working, same-origin-only resources, authored file and function
sizes, the vendored three.js digests, and the diagram's images: their
recorded digests, the 3 MB budget, the NASA credit in every language, and
that the scene asks for exactly the recorded files.

## Detailed page layout

| Path | Contents |
| --- | --- |
| `more.html` | Detailed page: markup, Content-Security-Policy (same origin only), 2D fallback diagram |
| `css/` | `base.css` (tokens, header, fonts), `sections.css`, `scheme.css` |
| `js/main.js`, `js/i18n.js` | Entry point and translation |
| `js/scheme-ui.js`, `js/scheme-story.js` | Diagram controls, steps and panel texts (dictionary keys only) |
| `js/scene*.js` | 3D diagram: layout, camera shots, the Earth, lights and halos, nodes and their motion, shaders, glow, quality, links, packets, particle stream, labels, controls, pointing |
| `assets/` | The diagram's Earth and star images from NASA ([provenance](assets/README.md)) |
| `i18n/` | Dictionaries |
| `fonts/` | Self-hosted OFL fonts ([provenance](fonts/README.md)) |
| `vendor/three/` | Unmodified three.js build ([provenance](vendor/three/README.md)) |

## The diagram

Six steps (connecting, inspection, probing, blocking and switching, drop,
own server) with Back/Next, three scenario buttons and a carrier selector.
The side panel says what the censor sees, what happens and why it matters.
The 3D scene loads only when the diagram approaches the viewport and WebGL 2
is available; it draws only while visible, stops in a background tab, offers a
stop-motion button and shows a static frame under `prefers-reduced-motion`.
Without WebGL, or without JavaScript, the same diagram is an inline SVG.

The path floats in front of the Earth seen from orbit: its night side with
city lights faces the viewer and the sunrise runs along its rim, under the
real star sky (`js/scene-earth.js`). The planet and the sky are NASA images
(Blue Marble Next Generation, Earth at Night, Deep Star Maps; public domain,
credited in the footer), recorded with their sources in
[assets](assets/README.md) and built by `../tools/landing-3d`. Desktops get
the full images, phones and small screens a smaller set (about 0.3 MB); the
scene draws before they arrive, and a failed download or a browser that asks
to save data leaves a dark planet with its atmosphere. The nodes are drawn in
code (`js/scene-nodes.js`, `js/scene-shaders.js`): a phone, the AEGIS client
as a gyroscope of light, the provider's inspection gate as an energy shield
with an observer, the user's own server as a dark monolith with the ordinary
page it shows, and the open internet as a sphere of points. Bright parts are
brighter than white and glow through a bloom pass written for this page with
three.js core parts (`js/scene-bloom.js`). `js/scene-quality.js` picks the
image set and glow quality, and if the frame rate stays low it first lowers
the pixel density, then turns the glow off.

Each step is shown by the nodes' own states (`js/scene-node-motion.js`): the
stretch between the client and the server is drawn as a tunnel sleeve and
packets take their carrier's shape only inside it; the phone's screen wakes
when the story starts; the observer turns to what the step is about (the
passing traffic, the server it probes, the lane it closes); the site card
brightens when it answers a probe; on a drop the client closes a shield; at
the last step a key turns beside the server to mark whose server it is.
These are illustrations of what happens and why, not of internal parameters.

Motion: each step has its own camera shot, from the whole path at the first
and last step to a closer view of what the step is about, and the camera
glides between shots with a damped spring (`js/scene-camera.js`). Traffic is
a stream of a few hundred small streaks in one instanced mesh
(`js/scene-flow*.js`): it spirals inside the tunnel, stops and turns red where
a path is closed, and at the switching step moves over to the HTTP/2 lane
starting at the client. Soft halos, arrival rings at the server and drifting
dust are sprites and points drawn in code (`js/scene-glow.js`). Pointing at a
node, or tapping it, lights its halo and label. Under
`prefers-reduced-motion` every step is one still frame at its explanatory
moment: the camera cuts to the shot, the nodes stand in their step's state
and the stream does not move.
Automatic carrier switching is shown only between HTTPS variants, as
implemented; Geneva is an explicit choice. The video-call variant is not
connected as a product data path, so the diagram marks it "in development",
previews it at step 1 only and draws no data flow for it
(`IN_DEVELOPMENT` in `js/scheme-story.js`).

## Third-party files and repository links

The page loads no third-party resources. Its Orbitron and Rajdhani fonts are
unmodified SIL OFL 1.1 files served from [fonts](fonts/README.md), which
records their pinned upstream commit, digests and licenses. The 3D diagram uses
three.js 0.184.0 (MIT, copyright three.js authors), unmodified from the npm
package and served from [vendor/three](vendor/three/README.md) with its
[LICENSE](vendor/three/LICENSE). The Earth and star images in
[assets](assets/README.md) are NASA imagery in the public domain, credited in
the footer without implying endorsement and without NASA insignia. Serve all
three directories with the page.

The page links to repository files by relative path: the AEGIS mark
`../assets/branding/aegis-mark.png` (branding lives in
[assets](../assets/README.md); documentation changes preserve image bytes), the
[MIT](../LICENSE-MIT), [Apache-2.0](../LICENSE-APACHE) and [NOTICE](../NOTICE)
files, and the README, SECURITY and PRIVACY documents. A static host must serve
them at the same relative paths or supply the matching approved documentation
URLs. Workspace metadata declares `MIT OR Apache-2.0`.
