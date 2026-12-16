use std::collections::BTreeMap;
use std::sync::Arc;

use tahsilat::Gateway;

use super::error::AppError;

/// The configured providers by name.
#[derive(Clone, Default)]
pub struct Gateways(BTreeMap<String, Arc<dyn Gateway>>);

impl Gateways {
    pub fn new(by_name: BTreeMap<String, Arc<dyn Gateway>>) -> Self {
        Gateways(by_name)
    }

    pub fn find(&self, name: &str) -> Option<&Arc<dyn Gateway>> {
        self.0.get(name)
    }

    pub fn get(&self, name: &str) -> Result<&Arc<dyn Gateway>, AppError> {
        self.find(name).ok_or_else(|| AppError::UnknownProvider(name.to_string()))
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &Arc<dyn Gateway>)> {
        self.0.iter()
    }

    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.0.keys()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
