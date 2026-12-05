import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./app/App";
import "./styles/globals.css";

// Fontul mono apare prima data pe etichetele pulsurilor: il incarcam din timp.
void document.fonts?.load('600 11px "Geist Mono Variable"');

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
