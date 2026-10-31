# ARGON Workstation: Professional SOC & Investigator UX Design Spec

## 1. Overview & Personas

ARGON is an isolated dark-web threat intelligence and forensic research platform. The workstation frontend is designed desktop-first for high-stress, prolonged investigative sessions (8–12 hours) in security operations centers (SOCs) and cybercrime intelligence units, with responsive support for field tablet triage.

### 1.1 User Personas
1. **SOC Analyst / Triage Specialist (Primary):** Needs high-density data tables, fast keyboard shortcuts (`Ctrl+K`), instant IOC pivot lookups, and clear, color-blind safe severity indicators.
2. **OSINT / Threat Intelligence Investigator:** Needs structured case dossiers, visual evidence timelines, forensic snapshot inspection with byte-level integrity verification, and STIX 2.1 export.
3. **Investigative Journalist / Academic Researcher:** Needs distraction-free reading of sanitised content, verifiable citations, clear provenance flags (`[SIMULATED]` vs `[CRAWLED]`), and low visual fatigue.
4. **Tenant Administrator:** Manages users, RBAC roles (`admin`, `analyst`, `auditor`, `compliance`), last-admin protection, password policies, and crawler scheduler controls.
5. **Compliance Officer:** Audits immutable hash chains, monitors sealed abuse incidents, oversees jurisdictional reporting (e.g. NCMEC, IWF), and verifies zero-contraband guarantees.

---

## 2. Information Architecture & Navigation

### 2.1 Shell Architecture
The workstation shell consists of three persistent layout tiers:
```
+-----------------------------------------------------------------------------------------------+
| TOP BAR: [Logo/Tenant]  [Egress: TOR OK]  [Session: 08:42]  [Role: ANALYST]  [Ctrl+K]  [BURN] |
+---------------+-------------------------------------------------------------------------------+
| PERSISTENT    | MAIN WORKSPACE CONTENT AREA                                                   |
| LEFT RAIL     |                                                                               |
|               |  - Routed View Header & Actions                                               |
| - Search      |  - Primary Data Display (Tables, Skeletons, Timelines)                         |
| - Cases       |  - Side Drawer / Inspector Panel (if active)                                  |
| - Evidence    |                                                                               |
| - Watchlists  |                                                                               |
| - Browser     |                                                                               |
| - Compliance  |                                                                               |
| - Admin       |                                                                               |
| - Settings    |                                                                               |
+---------------+-------------------------------------------------------------------------------+
| FOOTER: [Audit Hash: verified] [Tor Circuit: 3-hop isolated] [Latency: 42ms] [v3.1.0]         |
+-----------------------------------------------------------------------------------------------+
```

### 2.2 Top Bar Controls
- **Tenant Context Selector:** Displays current tenant (e.g. `Cyber Defense Unit Alpha`). Read-only for analysts; switchable for multi-tenant auditors.
- **Tor Egress Indicator:** Live badge (`TOR_PLAYWRIGHT_FIREFOX_ISOLATED` or warning `TOR_GATEWAY_OFFLINE`).
- **Session Countdown Timer:** Real-time countdown of the 10-minute access token. Yellow warning at `< 2m`. Prompts silent renewal or non-destructive re-auth modal.
- **Role Badge:** Pill badge showing `ADMIN`, `ANALYST`, `AUDITOR`, or `COMPLIANCE`.
- **Command Palette Trigger:** Button displaying `⌘K` or `Ctrl+K`.
- **Session Burn Button:** Distinct destructive button (Red accent with flame icon). Requires 1-click confirmation to destroy active sandboxes, rotate Tor circuits (`SIGNAL NEWNYM`), and purge in-memory session tokens.

### 2.3 Persistent Left Rail
- Slim icon + label rail on desktop (width: 240px; collapsible to 64px icon-only rail).
- Slides into an off-canvas drawer on tablet and mobile viewports (`< 1024px`).
- Route Navigation Items:
  1. **Search (`/search`):** Universal threat catalogue search, inverted index & tsvector queries, IOC lookup bar.
  2. **Cases (`/cases`):** Active case dossiers, notes, evidence attachments, and team assignments.
  3. **Evidence (`/evidence`):** Snapshot viewer, disarmed DOM inspection, media metadata, cryptographic timestamp verification, and STIX 2.1 exporter.
  4. **Watchlists (`/watchlists`):** Automated keyword and IOC alerts, notification rules, triage queue (`NEW`, `TRIAGED`, `DISMISSED`).
  5. **Browser (`/browser`):** Isolated read-only Tor sandbox viewer, remote DNS canary indicator, and circuit health monitor.
  6. **Compliance (`/compliance`):** Sealed abuse incidents, audit chain verification (`PersistentAuditLedger`), and jurisdictional reporting workflows.
  7. **Admin (`/admin`):** Tenant configuration, user management (with last-admin safeguards), crawler scheduler controls, and health diagnostics.
  8. **Settings (`/settings`):** Theme selection (Light, Dark, High-Contrast), display density (Comfortable, Compact), and keyboard shortcut reference.

### 2.4 Command Palette (`Ctrl/Cmd+K`)
An accessible modal overlay powered by Radix UI:
- **Instant Search:** Type any hash, onion domain, CVE, or keyword to execute global search.
- **Fast Navigation:** Jump directly to any case (`#CASE-102`), snapshot (`snp-xxx`), or system view.
- **Emergency Actions:** "Burn Session", "Toggle High Contrast", "Export STIX 2.1 Bundle".

---

## 3. Design Tokens & Accessibility System

### 3.1 Color Palette & Themes
Designed to minimize eye fatigue during 8+ hour dark-room shifts. Built with CSS variables mapped to Tailwind classes.

```css
:root {
  /* Light Theme (Clean Neutral Slate) */
  --bg-primary: #ffffff;
  --bg-secondary: #f8fafc;
  --bg-surface: #ffffff;
  --bg-elevated: #f1f5f9;
  --border-subtle: #e2e8f0;
  --border-strong: #cbd5e1;
  --text-primary: #0f172a;
  --text-secondary: #475569;
  --text-muted: #64748b;
  --accent: #2563eb;
  --accent-hover: #1d4ed8;
}

.dark {
  /* Dark Theme (Calm Low-Blue Zinc Slate) */
  --bg-primary: #090d16;
  --bg-secondary: #0f1523;
  --bg-surface: #141c2e;
  --bg-elevated: #1a243a;
  --border-subtle: #1e293b;
  --border-strong: #334155;
  --text-primary: #f8fafc;
  --text-secondary: #94a3b8;
  --text-muted: #64748b;
  --accent: #3b82f6;
  --accent-hover: #60a5fa;
}

.high-contrast {
  /* High-Contrast Mode (WCAG AAA - 7:1+ contrast) */
  --bg-primary: #000000;
  --bg-secondary: #0a0a0a;
  --bg-surface: #000000;
  --bg-elevated: #171717;
  --border-subtle: #525252;
  --border-strong: #ffffff;
  --text-primary: #ffffff;
  --text-secondary: #e5e5e5;
  --text-muted: #d4d4d4;
  --accent: #38bdf8;
  --accent-hover: #7dd3fc;
}
```

### 3.2 Color-Blind Safe Severity System
Colors are **never** used alone to convey meaning. Every severity badge combines:
1. An explicit text label (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`).
2. A distinct, standardized geometric icon.
3. High-contrast, color-blind tested hues (safe across Deuteranopia, Protanopia, and Tritanopia).

| Severity | Label | Icon | Dark Mode Hue | Border & Text |
| :--- | :--- | :--- | :--- | :--- |
| **Critical** | `CRITICAL` | `OctagonAlert` (Stop Sign) | `#dc2626` / `rgba(220,38,38,0.15)` | Crimson Red |
| **High** | `HIGH` | `TriangleAlert` (Yield Triangle) | `#ea580c` / `rgba(234,88,12,0.15)` | Vivid Orange |
| **Medium** | `MEDIUM` | `CircleAlert` (Circle) | `#d97706` / `rgba(217,119,6,0.15)` | Amber Gold |
| **Low** | `LOW` | `Shield` (Shield) | `#0284c7` / `rgba(2,132,199,0.15)` | Sky Blue |
| **Info** | `INFO` | `Info` (Information 'i') | `#64748b` / `rgba(100,116,139,0.15)` | Neutral Slate |

### 3.3 Typography & Sizing
- **UI Body Font:** `Inter`, system-ui, sans-serif (legible at small sizes: 11px–13px for dense tables).
- **Forensic Monospace Font:** `JetBrains Mono`, `Fira Code`, monospace (used for SHA-256 hashes, Bitcoin addresses, `.onion` domains, and code snippets).
- **Scale:**
  - Micro / Hash: `0.75rem` (12px), line-height: `1rem`
  - Compact Body: `0.8125rem` (13px), line-height: `1.25rem`
  - Base: `0.875rem` (14px), line-height: `1.375rem`
  - Subheader: `1.0rem` (16px), line-height: `1.5rem`
  - Header: `1.25rem` (20px), line-height: `1.75rem`
  - Page Title: `1.5rem` (24px), line-height: `2.0rem`

---

## 4. Component Library Specification (`frontend/src/components/ui/`)

All components are written in TypeScript using `@radix-ui/react-*` accessible headless primitives and styled with Tailwind CSS variables.

1. **`Button`:**
   - Variants: `primary`, `secondary`, `outline`, `ghost`, `destructive` (for Burn/Delete), `link`.
   - Sizes: `xs` (compact tables), `sm`, `md`, `lg`, `icon`.
   - Supports `loading` state with spinner and `disabled` state with accessible `aria-disabled`.
2. **`Input` & `Select`:**
   - Monospace variant for hash search.
   - Built-in clear button (`x`), leading icon slot (e.g. Search magnifier), error state with `aria-invalid`.
3. **`Tabs`:**
   - Radix Tabs primitive (`Tabs`, `TabsList`, `TabsTrigger`, `TabsContent`).
   - Accessible keyboard arrow navigation, active indicator pill.
4. **`Dialog` & `Drawer`:**
   - Radix Dialog for centered modals; Radix Dialog styled as slide-over right Drawer for deep forensic inspection without leaving the active case list.
   - Traps focus, handles `Escape` key, returns focus on unmount.
5. **`Toast`:**
   - Unobtrusive alerts in lower-right viewport. Auto-dismissing for non-critical notices; sticky for rate limits and background crawl completions.
6. **`Badge`:**
   - Variants: `default`, `secondary`, `outline`, `destructive`, and semantic severity badges (`critical`, `high`, `medium`, `low`, `info`).
7. **`Table`:**
   - Sortable columns with indicator arrows. Sticky header that remains visible on scroll.
   - Striped row hover, compact padding option for SOC analysts.
8. **`EmptyState`:**
   - Clean illustration/icon, contextual title, explanation, and primary action button (e.g., "No watchlists configured — Create your first watchlist").
9. **`Skeleton`:**
   - Animated shimmer placeholder matching the exact geometric footprint of loaded content (cards, tables, buttons).
10. **`Banner`:**
    - Full-width callout for system warnings: `OFFLINE_MODE`, `TOR_GATEWAY_OFFLINE`, `SIMULATED_DATA_NOTICE`.
11. **`CodeBlock`:**
    - Syntax-highlighted code/JSON viewer with copy button and line numbers.
12. **`CopyButton`:**
    - Inline icon button that copies text to clipboard and flashes a green checkmark icon for 1.5 seconds.
13. **`HashChip`:**
    - Specialized component for 64-hex SHA-256 and 56-char `.onion` strings.
    - Truncates intelligently (e.g. `5e88...42d8`), shows full text on hover tooltip, and copies on click.
14. **`Timeline`:**
    - Chronological vertical node list displaying forensic chain of custody, snapshot captures, notes, and task state changes.

---

## 5. Global UX Patterns & In-Memory Session Security

### 5.1 In-Memory Token Architecture
- Access tokens are stored **exclusively in React state / memory closure**.
- Tokens are **never** written to `localStorage`, `sessionStorage`, or window objects, neutralizing XSS credential theft.
- Silent refresh is performed via HttpOnly cookie or secure in-memory background refresh timer.

### 5.2 Non-Destructive Session Expiry Modal
- When an API request returns HTTP 401:
  - An overlay dialog appears: *"Session Expired. Enter password/TOTP to continue."*
  - The analyst re-authenticates in place.
  - The failed request is retried automatically.
  - **Zero Loss of State:** Active search filters, unsubmitted investigator case notes, and tab states remain completely intact.

### 5.3 Error Boundary with Request ID
- All pages are wrapped in a root Error Boundary.
- Unhandled crashes display a calm error screen:
  - Human-readable error message.
  - Diagnostic Request ID: `req-xxxx-xxxx` (for SOC audit logs).
  - One-click "Copy Diagnostic Log" and "Recover View" button.

### 5.4 Offline & Tor-Down Indicator
- When the backend or Tor proxy is unreachable, a persistent top banner alerts the analyst:
  - `⚠️ TOR GATEWAY OFFLINE: Live dark-web fetches paused. Research limited to cached snapshots.`
  - Automatic exponential-backoff retry indicator with manual "Retry Connection" button.

---

## 6. Typed API Client Architecture

A centralized API module (`frontend/src/lib/api.ts`):
- Base URL read from `process.env.NEXT_PUBLIC_API_URL` (defaulting to `http://localhost:8000`).
- Types generated directly from FastAPI's OpenAPI schema:
  - `Case`, `Snapshot`, `Entity`, `Task`, `Watchlist`, `Alert`, `Incident`, `ComplianceReport`.
- Centralized interceptors:
  - **401 Unauthorized:** Triggers session-renewal event without redirecting away from active draft.
  - **429 Too Many Requests:** Triggers a polite rate-limit Toast with countdown seconds.
  - **5xx Server Errors:** Formats error into structured UI notification with request correlation ID.
