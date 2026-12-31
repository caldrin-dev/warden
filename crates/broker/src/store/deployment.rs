//! Which database a broker works on: the value of `WARDEN_DEPLOYMENT`.

use std::fmt;

use warden_broker_proto::Id;

/// The variable that names the deployment.
pub const DEPLOYMENT: &str = "WARDEN_DEPLOYMENT";

const MALFORMED: &str = "must be <schema>:<id>, as `warden-server init-database` printed it, or \
                         as the file that WARDEN_DB_PATH named in an earlier version holds it";

const WRONG_SCHEMA: &str = "names a schema that does not belong to its id. Copy the whole value \
                            again, as `warden-server init-database` printed it, or from the file \
                            that WARDEN_DB_PATH named in an earlier version";

/// A database schema and the random id stored in it, written `<schema>:<id>`. Every
/// connection checks both, so that a broker never works on another one's data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deployment {
    schema: String,
    id: Id,
    /// Whether it was found in a database of the standalone mode.
    standalone: bool,
}

impl Deployment {
    /// One that no database has yet.
    pub(super) fn random() -> Self {
        let id = Id::random();
        Self {
            schema: format!("warden_{id}"),
            id,
            standalone: false,
        }
    }

    /// The one of `id` in a database of the standalone mode.
    pub(super) fn standalone(id: Id) -> Self {
        Self {
            schema: format!("warden_{id}"),
            id,
            standalone: true,
        }
    }

    /// Whether it is of a database of the standalone mode.
    pub(crate) const fn is_standalone(&self) -> bool {
        self.standalone
    }

    /// Parse the value of `WARDEN_DEPLOYMENT`.
    ///
    /// # Errors
    /// Why it was refused, and what to do. Never the value.
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        let (schema, id) = value.trim().split_once(':').ok_or(MALFORMED)?;
        let id = Id::try_from(id.to_owned()).map_err(|_| MALFORMED)?;
        // The offline importer uses `warden`, and `init-database` a schema named after the id.
        if schema != "warden" && schema != format!("warden_{id}") {
            return Err(WRONG_SCHEMA);
        }
        Ok(Self {
            schema: schema.to_owned(),
            id,
            standalone: false,
        })
    }

    /// The schema, which needs no quoting in SQL.
    #[must_use]
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// The id that the schema's `broker_identity` holds.
    #[must_use]
    pub const fn id(&self) -> &Id {
        &self.id
    }
}

impl fmt::Display for Deployment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.schema, self.id)
    }
}

/// The database that the `PG*` variables name is not the deployment's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WrongDatabase {
    /// It has no such schema, or no tables of warden's in it. It may once it is restored.
    #[error(
        "the database that PGHOST and PGDATABASE name has no deployment {0}. Correct them, or \
         WARDEN_DEPLOYMENT, or restore the database. warden never creates one by itself: a new \
         one, from `warden-server init-database`, has no agents, passkeys or grants"
    )]
    Missing(Deployment),
    /// Its schema holds another id, or none that this version knows.
    #[error(
        "the database that PGHOST and PGDATABASE name does not hold deployment {0}: it belongs \
         to another deployment or a later version of warden, or its import did not finish. \
         Correct them, or WARDEN_DEPLOYMENT"
    )]
    Another(Deployment),
    /// It was prepared for the standalone mode, which the hosted service never works on.
    #[error("{STANDALONE_DATABASE}")]
    Standalone(Deployment),
}

/// Why the hosted service and its commands refuse a database of the standalone mode.
pub(crate) const STANDALONE_DATABASE: &str = "the database that PGHOST and PGDATABASE name is a \
    database of warden's standalone mode: set WARDEN_MODE=standalone, or correct PGHOST and \
    PGDATABASE";

#[cfg(test)]
mod tests {
    use super::{Deployment, MALFORMED, WRONG_SCHEMA};

    const ID: &str = "40ad20029e94984d193159667b296d8a";

    #[test]
    fn a_deployment_is_read_back_as_it_is_written() {
        let random = Deployment::random();
        assert_eq!(Deployment::parse(&random.to_string()), Ok(random));
        for schema in ["warden".to_owned(), format!("warden_{ID}")] {
            let value = format!("{schema}:{ID}");
            // A file's content ends with a newline.
            let parsed = Deployment::parse(&format!("{value}\n")).unwrap();
            assert_eq!((parsed.schema(), parsed.id().as_str()), (&*schema, ID));
            assert_eq!(parsed.to_string(), value);
        }
    }

    #[test]
    fn anything_else_is_refused() {
        for value in [
            "",
            "warden",
            ID,
            "warden:",
            &format!("warden:{ID}0"),
            "warden:x",
        ] {
            assert_eq!(Deployment::parse(value), Err(MALFORMED), "{value}");
        }
        for schema in [
            "",
            "public",
            "Warden",
            "warden_",
            "warden,public",
            "warden ",
        ] {
            let value = format!("{schema}:{ID}");
            assert_eq!(Deployment::parse(&value), Err(WRONG_SCHEMA), "{value}");
        }
        let other = format!("warden_{}:{ID}", "0".repeat(32));
        assert_eq!(Deployment::parse(&other), Err(WRONG_SCHEMA));
    }
}
