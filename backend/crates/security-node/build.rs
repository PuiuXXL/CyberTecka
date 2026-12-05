// `sqlx::migrate!` include migratiile la compilare; o migratie noua trebuie sa
// recompileze crate-ul (recomandarea sqlx, `sqlx migrate build-script`).
fn main() {
    println!("cargo:rerun-if-changed=../../migrations");
}
