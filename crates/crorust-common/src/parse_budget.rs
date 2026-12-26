use anyhow::{ensure, Result};

/// Cumulative memory and recursion-depth budget shared across nested binary or XML
/// parsers to prevent offset-aliasing amplification and stack-overflow DoS.
#[derive(Debug, Clone)]
pub struct ParseBudget {
    max_bytes: usize,
    used_bytes: usize,
    max_depth: usize,
    current_depth: usize,
}

impl ParseBudget {
    pub fn new(max_bytes: usize, max_depth: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            max_depth,
            current_depth: 0,
        }
    }

    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub fn remaining_bytes(&self) -> usize {
        self.max_bytes.saturating_sub(self.used_bytes)
    }

    /// Charges `payload_bytes + struct_overhead` against the cumulative budget.
    /// Callers must pass a non-zero `struct_overhead` for variable-length records
    /// so zero-length aliased entries cannot bypass the budget.
    pub fn charge(
        &mut self,
        payload_bytes: usize,
        struct_overhead: usize,
        label: &str,
    ) -> Result<()> {
        let cost = payload_bytes.saturating_add(struct_overhead);
        self.used_bytes = self.used_bytes.saturating_add(cost);
        ensure!(
            self.used_bytes <= self.max_bytes,
            "{label} exceeded parse memory budget ({} > {} bytes)",
            self.used_bytes,
            self.max_bytes
        );
        Ok(())
    }

    /// Enters one nesting level, failing closed if `current_depth > max_depth`.
    pub fn enter_depth(&mut self, label: &str) -> Result<()> {
        self.current_depth = self.current_depth.saturating_add(1);
        ensure!(
            self.current_depth <= self.max_depth,
            "{label} exceeded maximum nesting depth ({} > {})",
            self.current_depth,
            self.max_depth
        );
        Ok(())
    }

    pub fn exit_depth(&mut self) {
        self.current_depth = self.current_depth.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_budget_catches_zero_length_offset_aliasing_and_depth() {
        let mut budget = ParseBudget::new(1024, 3);
        for _ in 0..42 {
            budget.charge(0, 24, "empty-string").unwrap();
        }
        // 43 * 24 = 1032 > 1024 -> fails even though payload bytes == 0!
        assert!(budget.charge(0, 24, "empty-string").is_err());

        let mut depth_budget = ParseBudget::new(1024, 2);
        depth_budget.enter_depth("xml").unwrap();
        depth_budget.enter_depth("xml").unwrap();
        assert!(depth_budget.enter_depth("xml").is_err());
        depth_budget.exit_depth();
        depth_budget.exit_depth();
        depth_budget.enter_depth("xml").unwrap();
    }
}
