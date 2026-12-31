# AGENTS.md: Icarus frontend UI rules

The Icarus console is built on **Talos UI** (`@talos-ui/angular`, `@talos-ui/core`, `@talos-ui/tokens`, installed from npm). Keep it that way: Talos is the design system, Icarus is a consumer.

## Rules

- **Use Talos components** for controls and common patterns: `talosButton`, `talos-form-field` + `talosInput`/`talosCheckbox`, `talos-select-input`, `talos-slide-toggle`, `talos-chip`, `talosBadge`, `talos-status-tag`, `talos-button-group` (segmented filters), `talos-tabs`, `talos-side-panel`, `talos-card*`, `talos-alert`/`talos-banner`, `talos-spinner`/`talos-skeleton`, Talos dropdown, and `TalosDialogService` for dialogs and confirms. Import from the group entry points (`@talos-ui/angular/form`, `/button`, `/feedback`, `/layout`, `/data-display`, `/data-grid`, `/dropdown`, ...).
- **Check the installed version** before using a component: `node_modules/@talos-ui/angular/types/*.d.ts` is the authority. The Talos repo (`../../../talos-ui`) is often ahead of npm.
- **No `!important`** (stylelint `declaration-no-important`). Unlayered component CSS already beats Talos.
- **Tokens only.** No hex, `rgb()`, `hsl()` or named colours in SCSS. Use `var(--talos-*)`, or `color-mix(in srgb, var(--talos-<intent>) N%, transparent)` for tints. Only the logo SVG keeps literal colours.
- **Brand** lives in `src/brand/icarus.brand.json` (Talos BrandGuide v2). Change seeds there, then run `npm run brand:css` to regenerate `src/brand/brand.css`. Do not hand-override `--talos-*` tokens.
- **Typography** comes from Talos (`--talos-font-sans`, `--talos-font-display`, `--talos-font-size-*`). No web-font imports.
- **Cascade layers.** Talos styles live in `talos.*` layers, and unlayered CSS beats every layer. Never set `display`, `padding`, `margin` and the like on a Talos host or class from component SCSS unless you mean to override Talos. Global resets go in `@layer icarus.reset` (declared first in `src/layers.css`).
- **Native controls** need a reason. If a plain `<button>`/`<input>`/`<textarea>`/`<select>` is truly required, put `<!-- talos-allow: <reason> -->` on the line before it.
- **Gaps.** If Talos lacks something generic, it belongs in Talos first. If it is niche to Icarus, build it here and list it in the Atlas hub (`../../../projects/icarus.md`, "Built in Icarus first").

## Checks

```bash
npm run lint:talos      # stylelint (no literal colours) + template guard (no native controls)
npm run build           # production build; budgets in angular.json
```

## Known Talos 1.2.0 issues (work around, do not patch node_modules)

- `talos-expansion-panel` throws NG0919 at runtime (circular import in the Talos layout bundle). Use a native `<details>` styled with tokens.
- Unit tests that import `@talos-ui/angular/feedback` fail under Vitest with a TDZ error on `TalosSpinnerLabelDirective` (same cause, spinner). The app build is unaffected.
- Not published yet (in Talos source only): avatar, tag, tree, empty-state, drawer, popover.
- `talos-main-layout` sets `contain: layout style` on `.main-content-wrapper`, which shifts fixed-position panels (`talos-autocomplete`) by the sidebar width. `dashboard.component.scss` resets it to `contain: style`; remove that once Talos fixes it.
- `talos-select-input` renders its panel inside the host, so cards with `overflow: hidden` clip it. Screens set `overflow: visible` on the card parts. `!important` is never needed for this (Talos is layered) and stylelint now rejects it.
- `talos-side-nav` always shows a footer user card (demo default); the dashboard hides it with CSS.
- For user pickers use `talos-autocomplete` (keyboard, ARIA, fixed panel), not a hand-built list. It has no free-text mode: the value is set only when an option is picked.

## Talos MCP server

Talos ships an MCP server (`@talos-ui/mcp`, run with `npx -y @talos-ui/mcp`) that lists components and their inputs/outputs, generates snippets, validates BrandGuide JSON and checks token usage. Add it to your agent's MCP config if you use one. Its catalogue follows the Talos repo, so still confirm against the installed `.d.ts`.
