# EvidenceDesk UI constraints

## Stack and reuse

- Render pages with FastAPI and Jinja2. Use native HTML controls and small JavaScript files for interactions such as dialogs and theme switching.
- Serve CSS, JavaScript, and fonts locally under the existing Content Security Policy. Use DM Sans for interface text and monospace for hashes, identifiers, and audit timestamps.
- Reuse the base layout, page heading macro, status icon macros, and shared styles. Add a component when markup or behavior repeats across pages.

## Layout and navigation

- Keep the brand on the left, primary navigation centered, and theme and sign-out controls on the right. Use the same segmented style for navigation and theme controls.
- Give each page one descriptive heading. Put the main action beside it. Add brief context only when it helps users understand the page or act.
- Use compact tables, subtle borders, and flat surfaces. Avoid raised panels, decorative copy, badges, and emojis.
- Show a labeled back arrow on case detail pages. Use dialogs for quick actions and audit details. Keep keyboard focus predictable and return it to the trigger when a dialog closes.

## Themes and evidence display

- Use the existing light and dark palettes. Persist the user's choice across navigation and reloads.
- Pair status colors with distinct icons and accessible labels. Keep the sign-out icon in the warning color.
- Truncate long values in tables and show full values in the detail view. Use plain field labels and thin dividers to separate detail rows.
- Show compact timestamps in lists. Timestamp values remain in UTC and the detailed views identify the timezone where relevant.
