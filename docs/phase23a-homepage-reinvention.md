# Honeynet V4 — Phase 23A & 23A.2 Public Homepage Reinvention

**Branch:** `feature/phase-22a-data-reliability`  
**Status:** Implemented & Verified (Public Homepage Only)

---

## 1. Design Summary
Honeynet's public homepage (`frontend/src/public/`) was rebuilt from the ground up with an industrial, precision-engineered dark aesthetic (`#080808` primary background, `#101010` / `#171717` neutral surfaces, `#F2F1ED` primary text, `#FF9D00` signature amber accent, `#45D9E8` operational cyan).

## 2. Files Created & Modified
- **Created:**
  - `frontend/src/public/HoneynetCore3D.tsx` — Lazy-loaded procedural 5-layer Three.js Honeynet Core.
  - `frontend/src/public/HoneynetCoreFallback.tsx` — Static architectural SVG schematic for reduced-motion or WebGL-unavailable contexts.
  - `frontend/src/public/SoftwareShowcase.tsx` — Interactive synthetic investigation workspace (`HN-0419`, `HN-0420`, `HN-0421`) with terminal replay, seek slider, rules, ATT&CK mappings, AI review, and historical correlation.
  - `frontend/src/public/LocalIntelligenceSection.tsx` — 5-stage evidence-to-explanation pipeline and illustrative Copilot exchange with clickable citations.
  - `frontend/src/public/CapabilitiesAndArchitecture.tsx` — Editorial vertical 8-module capability switcher (`01`–`08`) and interactive 9-node real-data-flow architecture diagram.
  - `frontend/src/public/v4Data.ts` — Isolated synthetic session, capability, stage, and architecture data.
- **Modified:**
  - `frontend/src/public/LandingPage.tsx`, `frontend/src/public/landing.css`, `frontend/src/public/SiteMicroInteractions.ts`, `frontend/index.html`, `frontend/package.json`, `frontend/package-lock.json`.

## 3. New Dependencies
- `three` and `@types/three` (installed in `frontend/`). No overlapping animation libraries were added; Motion (`motion/react`) was reused for UI reveals.

## 4. 3D Honeynet Core Geometry & Studio Lighting (Phase 23A.2 Refined)
- **Layer 1 (Protective Smoked Glass):** Dark smoked `MeshPhysicalMaterial` (`0x080a0d`, `opacity: 0.28`, `clearcoat: 0.85`, `ior: 1.48`) seated flush inside a machined steel retaining rim — zero milky white glare.
- **Layer 2 (Matte Graphite Outer Housing):** Matte graphite aluminum (`0x32353b`, `roughness: 0.36`, `metalness: 0.72`) beveled hexagonal chassis with flush titanium screws, recessed side cooling louvers, and engraved `HONEYNET // CORE` branding.
- **Layer 3 (Honeycomb Sensor Array):** 37 deep black physically recessed hexagonal cells (`InstancedMesh`, ~81% dark, ~19% selective amber illumination).
- **Layer 4 (Central Intelligence Core):** Hexagonal processor die with illuminated Honeynet hexagonal symbol, radial collar, and contained warm amber `PointLight`.
- **Layer 5 (Precision Circuit Board):** Dedicated hexagonal PCB carrier with procedural etched amber/cyan circuit traces.
- **Layer 6 (Isolated Base Assembly):** Stepped dark chassis pedestal, 6 corner alignment posts, and recessed I/O port block.
- **Lighting & Framing:** Custom dark-studio `PMREMGenerator` environment (`buildDarkStudioEnv`), `HemisphereLight`, warm key, cool rim, `ACESFilmicToneMapping` (`1.18`), radial contact shadow, ~15% smaller apparent model scale (`z = 7.25`) for balanced three-quarter framing, and a single consolidated toolbar (`Drag to rotate` / hovered layer, `Pause`, `Reset`).

## 5. Motion, Performance & Isolation
- **Bundle Budget (`npm.cmd run build:public`):** `index.js` `131.39 kB` gzip + lazy `HoneynetCore3D` chunk `150.24 kB` gzip (`279,306` bytes total JS gzipped vs `500 KiB` budget; `verify-public-bundle.mjs` passed).
- **Performance Guards:** Delta-time (`dt <= 0.05s`) loop, adaptive DPR (`<= 1.5` mobile, `<= 2` desktop), `IntersectionObserver` + `document.hidden` rendering suspension, `webglcontextlost`/`restored` handling, zero per-frame React re-renders, and full GPU resource disposal on unmount.
- **Browser Verification:** 0 console/page errors, 0 horizontal overflow across all 8 viewports (`360x800`, `390x844`, `768x1024`, `1024x768`, `1366x768`, `1536x864`, `1920x1080`, `2560x1440`), `280 ms` FCP, `62 ms` load, `11 MB` JS heap in headless Chromium.
