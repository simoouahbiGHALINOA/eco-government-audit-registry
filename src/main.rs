use eco_government_audit_registry::AuditRegistry;

fn main() {
    let mut registry = AuditRegistry::new();
    if let Err(error) = registry.append(
        1_000,
        "service-clerk-18",
        "permit.application_received",
        "application-2048",
        "channel=counter",
    ) {
        eprintln!("could not append audit event: {error:?}");
        std::process::exit(1);
    }
    let last_hash = match registry.append(
        1_015,
        "reviewer-6",
        "permit.review_completed",
        "application-2048",
        "decision=approved",
    ) {
        Ok(record) => record.hash.clone(),
        Err(error) => {
            eprintln!("could not append audit event: {error:?}");
            std::process::exit(1);
        }
    };

    match registry.verify() {
        Ok(()) => println!(
            "Verified {} audit records; chain tip {}",
            registry.records().len(),
            last_hash
        ),
        Err(error) => {
            eprintln!("audit verification failed: {error:?}");
            std::process::exit(1);
        }
    }
}
