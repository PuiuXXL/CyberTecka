//! Injectarea de defecte pentru harness-ul de laborator (etapa 7).
//!
//! `AHPQ_FAULT_INJECT=<punct>[,<punct>...]` face ca procesul agentului sa se
//! opreasca brusc (exit 86, fara cleanup) cand atinge punctul numit,
//! simuland o cadere. Fara variabila, functiile nu fac nimic.

/// Dupa scrierea primului fisier al unei restaurari (faza `applying`).
pub const RESTORE_AFTER_FIRST_FILE: &str = "restore-after-first-file";

const ENV: &str = "AHPQ_FAULT_INJECT";

fn armed(point: &str) -> bool {
    std::env::var(ENV).is_ok_and(|v| v.split(',').any(|p| p.trim() == point))
}

/// Opreste procesul daca punctul este armat.
pub fn crash_point(point: &str) {
    if armed(point) {
        tracing::error!(point, "fault injection: simulated crash");
        std::process::exit(86);
    }
}

/// Avertizeaza la pornire daca injectarea este activa.
pub fn announce() {
    if let Ok(v) = std::env::var(ENV) {
        tracing::warn!(points = %v, "fault injection armed (lab harness only)");
    }
}
