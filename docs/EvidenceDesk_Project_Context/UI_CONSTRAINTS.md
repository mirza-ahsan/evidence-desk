# EvidenceDesk UI constraints

## Stack and reuse

- Render pages with FastAPI and Jinja2. Use native HTML controls and small JavaScript files for interactions such as dialogs and theme switching.
- Serve CSS, JavaScript, and fonts locally under the existing Content Security Policy. Use DM Sans for interface text and monospace for hashes, identifiers, and audit timestamps.
- Reuse the base layout, page heading macro, status icon macros, and shared styles. Add a component when markup or behavior repeats across pages.

## Layout and navigation

- Use the shared container, capped at 1200px, for the header and main content. Headings, filters, and tables share the same content edge. Use the 4, 8, 12, 16, and 24px spacing tokens for component rhythm.
- Use a sticky 44px header with plain navigation links beside the brand and theme, username, and sign-out controls on the right. Keep both theme icons visible. The Admin sidebar uses a soft active surface and a separate primary marker to the left. Below 720px, use a native menu disclosure.
- Give each page one descriptive heading. Align the main action to its right and center it vertically. Match the action height to filter controls.
- Keep visible keyboard focus, a skip link, and reduced-motion support. Use a labeled back arrow on case details. Restore focus to dialog triggers when dialogs close.
- Use flat surfaces, consistent borders, compact tables, and concise copy. Avoid badges, emojis, and decorative text.

## Themes and evidence display

- Use the shared light and dark tokens. Persist theme preferences and apply them before the stylesheet paints. Keep sign-out warning-colored.
- Left-align table text and right-align numbers and action columns. Use tabular figures, compact rows, hover feedback, and sticky headers in scrollable table regions.
- Use fixed-width monospace UTC timestamps and truncate hashes in tables. Preserve full values in detail views or make them available on inspection. Use muted labels, a 160px label column where space permits, and 1px row dividers.
- Use a timeline rail with a fixed-width time column. Keep event types readable as text and use distinct markers when event type is exposed in the markup.
- Pair semantic success, warning, error, and info colors with distinct icon shapes and accessible labels. Use a 3px status edge for inline messages. Empty states should state the next action in one short line where one exists.

## Sign-in page

Sign-in is the only screen with a brand panel and a workflow strip. The page background carries a thin diagonal line texture drawn from the content color. Panels are borderless; the showcase area is transparent so the page texture shows behind it. Each workflow step is a rounded tile with the icon above its label. No connector lines, separator glyphs, or tinted panels. The compact form stays in view on small screens. Other pages keep the flat, compact layout.
