use sha2::{Digest, Sha256};

const HASH_VERSION: &[u8] = b"eco-government-audit-registry:v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub sequence: u64,
    pub timestamp_minute: u64,
    pub actor: String,
    pub action: String,
    pub subject: String,
    pub payload: String,
    pub previous_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppendError {
    EmptyActor,
    EmptyAction,
    EmptySubject,
    TimestampOutOfOrder,
    SequenceOverflow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationError {
    InvalidSequence { index: usize },
    InvalidPreviousHash { index: usize },
    InvalidHash { index: usize },
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuditRegistry {
    records: Vec<AuditRecord>,
}

impl AuditRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    pub fn append(
        &mut self,
        timestamp_minute: u64,
        actor: impl Into<String>,
        action: impl Into<String>,
        subject: impl Into<String>,
        payload: impl Into<String>,
    ) -> Result<&AuditRecord, AppendError> {
        let actor = actor.into();
        let action = action.into();
        let subject = subject.into();
        let payload = payload.into();
        if actor.trim().is_empty() {
            return Err(AppendError::EmptyActor);
        }
        if action.trim().is_empty() {
            return Err(AppendError::EmptyAction);
        }
        if subject.trim().is_empty() {
            return Err(AppendError::EmptySubject);
        }
        if self
            .records
            .last()
            .is_some_and(|record| timestamp_minute < record.timestamp_minute)
        {
            return Err(AppendError::TimestampOutOfOrder);
        }

        let sequence =
            u64::try_from(self.records.len()).map_err(|_| AppendError::SequenceOverflow)?;
        let previous_hash = self
            .records
            .last()
            .map(|record| record.hash.clone())
            .unwrap_or_default();
        let mut record = AuditRecord {
            sequence,
            timestamp_minute,
            actor,
            action,
            subject,
            payload,
            previous_hash,
            hash: String::new(),
        };
        record.hash = hash_record(&record);
        self.records.push(record);
        Ok(self.records.last().expect("record was appended"))
    }

    pub fn verify(&self) -> Result<(), VerificationError> {
        verify_records(&self.records)
    }
}

pub fn verify_records(records: &[AuditRecord]) -> Result<(), VerificationError> {
    let mut previous_hash = String::new();
    for (index, record) in records.iter().enumerate() {
        if record.sequence != index as u64 {
            return Err(VerificationError::InvalidSequence { index });
        }
        if record.previous_hash != previous_hash {
            return Err(VerificationError::InvalidPreviousHash { index });
        }
        if record.hash != hash_record(record) {
            return Err(VerificationError::InvalidHash { index });
        }
        previous_hash.clone_from(&record.hash);
    }
    Ok(())
}

fn hash_record(record: &AuditRecord) -> String {
    let mut hasher = Sha256::new();
    hasher.update(HASH_VERSION);
    hasher.update(record.sequence.to_be_bytes());
    hasher.update(record.timestamp_minute.to_be_bytes());
    for field in [
        record.actor.as_str(),
        record.action.as_str(),
        record.subject.as_str(),
        record.payload.as_str(),
        record.previous_hash.as_str(),
    ] {
        hash_field(&mut hasher, field.as_bytes());
    }
    let digest = hasher.finalize();
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut output, "{byte:02x}").expect("writing to a string cannot fail");
    }
    output
}

fn hash_field(hasher: &mut Sha256, field: &[u8]) {
    hasher.update((field.len() as u64).to_be_bytes());
    hasher.update(field);
}

#[cfg(test)]
mod tests {
    use super::{AppendError, AuditRegistry, VerificationError, verify_records};

    #[test]
    fn appends_a_linked_sha256_chain_and_verifies_it() {
        let mut registry = AuditRegistry::new();
        let first = registry
            .append(100, "clerk-7", "case.opened", "case-42", "received")
            .expect("valid record")
            .clone();
        let second = registry
            .append(101, "reviewer-2", "case.approved", "case-42", "permit")
            .expect("valid record")
            .clone();

        assert_eq!(registry.records().len(), 2);
        assert_eq!(first.sequence, 0);
        assert_eq!(first.previous_hash, "");
        assert_eq!(first.hash.len(), 64);
        assert_eq!(second.sequence, 1);
        assert_eq!(second.previous_hash, first.hash);
        assert!(registry.verify().is_ok());
    }

    #[test]
    fn detects_payload_and_link_tampering() {
        let mut registry = AuditRegistry::new();
        registry
            .append(1, "clerk", "case.created", "case-1", "submitted")
            .expect("valid record");
        registry
            .append(2, "reviewer", "case.reviewed", "case-1", "complete")
            .expect("valid record");

        let mut altered = registry.records().to_vec();
        altered[0].payload = "changed".into();
        assert_eq!(
            verify_records(&altered),
            Err(VerificationError::InvalidHash { index: 0 })
        );

        let mut altered = registry.records().to_vec();
        altered[1].previous_hash = "forged".into();
        assert_eq!(
            verify_records(&altered),
            Err(VerificationError::InvalidPreviousHash { index: 1 })
        );
    }

    #[test]
    fn enforces_required_fields_and_monotonic_timestamps() {
        let mut registry = AuditRegistry::new();
        assert_eq!(
            registry.append(1, " ", "case.created", "case-1", ""),
            Err(AppendError::EmptyActor)
        );
        registry
            .append(10, "clerk", "case.created", "case-1", "")
            .expect("valid record");
        assert_eq!(
            registry.append(9, "clerk", "case.updated", "case-1", ""),
            Err(AppendError::TimestampOutOfOrder)
        );
        assert_eq!(
            registry.append(10, "clerk", " ", "case-1", ""),
            Err(AppendError::EmptyAction)
        );
    }

    #[test]
    fn detects_sequence_edits_and_accepts_empty_registry() {
        let mut registry = AuditRegistry::new();
        assert!(registry.verify().is_ok());
        registry
            .append(1, "clerk", "case.created", "case-1", "")
            .expect("valid record");
        let mut altered = registry.records().to_vec();
        altered[0].sequence = 7;
        assert_eq!(
            verify_records(&altered),
            Err(VerificationError::InvalidSequence { index: 0 })
        );
    }
}
