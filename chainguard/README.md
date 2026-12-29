# ChainGuard Frontend

React + Vite web application for the ChainGuard digital evidence management system.

## Tech Stack

- **Frontend:** React 19, Vite 8, Tailwind CSS v4, React Router 7, Framer Motion, Chart.js, Axios, React Icons
- **Client-Side Hashing:** Real SHA-256 via the browser SubtleCrypto API (`src/utils/hash.js`, requires HTTPS in hosted environments or `localhost` in development)
- **Live Backend Integration:** Connects to the Node.js/Express REST API via `src/services/api.js` (`VITE_API_URL`) for JWT authentication, encrypted evidence upload/download/view, Ganache verification, custody timelines, and Judge/CBI anomaly alerts.

## Prerequisites

- **Node.js 20.19+** (or **22.12+**), required by Vite 8
- Running ChainGuard backend (`VITE_API_URL`)

## Getting Started

```bash
cp .env.example .env    # set VITE_API_URL (default: http://localhost:5000/api)
npm install
npm run dev             # start dev server at http://localhost:5173
npm run lint            # run oxlint
npm run build           # production build -> dist/
npm run preview         # preview production build locally
```

## Project Structure

```
src/
  components/    Navbar, Footer, ProtectedRoute, cards, charts, diagrams, loaders
  pages/         Landing, Login, Dashboard, Upload, CaseDetail,
                 AIDetection, BlockchainVerification, ChainOfCustody, Roles
  layouts/       MainLayout (navbar + footer + FAB wrapper)
  context/       AuthContext (JWT session), ThemeContext (dark/light), ToastContext
  data/          dummyData.js (static landing team list & role overview cards)
  services/      api.js (Axios client for /api/auth, /api/cases, /api/evidence, /api/ai)
  utils/         hash.js (SubtleCrypto SHA-256 helper)
```

## Notes

- Public self-registration is disabled; `/login` provides sign-in only for administrator-provisioned accounts.
- Light/dark theme toggle is in the navbar.
- Reduced motion is respected (`prefers-reduced-motion`).
