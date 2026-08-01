import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import App from "./App";

/*
 * Self-hosted variable faces — the DeepSense design system type stack (§8.1).
 * Archivo (display, condensed via its width axis) for headlines and the
 * wordmark; Instrument Sans for UI text; Spline Sans Mono for every measured
 * value and micro-label. Bundled rather than CDN-loaded so the console renders
 * correctly on an air-gapped deployment.
 */
import "@fontsource-variable/archivo/wdth.css"; // display + wordmark
import "@fontsource-variable/instrument-sans"; // UI text
import "@fontsource-variable/spline-sans-mono"; // data + micro-labels

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </React.StrictMode>,
);
