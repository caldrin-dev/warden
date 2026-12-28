//! Parse a single GraphQL operation. A query name is never a permission.
//! Only one named repository, a verified PR node or the client's field
//! discovery request is allowed at the document root. Mutations are rebuilt.
use super::{Binding, Failure, Payload, rest};
use graphql_parser::query::{
    self as q, Definition, Field, OperationDefinition, Selection, SelectionSet,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use warden_broker_proto::release::RepoName;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    query: String,
    #[serde(default)]
    variables: Value,
}

// Bound nesting before calling a recursive parser. The client sends variable
// values separately. Inline block strings, escapes and comments are unnecessary.
fn bounded(text: &str) -> bool {
    if text.len() > 32768
        || !text.is_ascii()
        || text.contains(['#', '\\'])
        || text.contains("\"\"\"")
    {
        return false;
    }
    let mut quoted = false;
    let mut depth = 0i32;
    for b in text.bytes() {
        match b {
            b'"' => quoted = !quoted,
            _ if quoted => {}
            b'{' | b'(' | b'[' => depth += 1,
            b'}' | b')' | b']' => depth -= 1,
            _ => {}
        }
        if !(0..=24).contains(&depth) {
            return false;
        }
    }
    !quoted && depth == 0
}

fn argument(field: &Field<'_, String>, key: &str, vars: &Value) -> Result<String, Failure> {
    let mut values = field.arguments.iter().filter(|(k, _)| k == key);
    let (_, value) = values.next().ok_or(Failure::Denied)?;
    if values.next().is_some() {
        return Err(Failure::Denied);
    }
    match value {
        q::Value::String(literal) => Ok(literal.clone()),
        q::Value::Variable(var) => vars[var].as_str().map(str::to_owned).ok_or(Failure::Denied),
        _ => Err(Failure::Denied),
    }
}

fn node_id(s: &str) -> bool {
    (1..=192).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+/-=".contains(&b))
}

const FIELDS:&str="__typename additions assignees author authorAssociation authorEmail autoMergeRequest avatarUrl
 baseRefName baseRefOid body bodyText changedFiles checkSuite closed closedAt color comments commit commitBody
 commitHeadline commits completed completedAt conclusion content context contexts createdAt createdBy databaseId
 defaultBranchRef deletions description detailsUrl diffHunk dueOn email enabledAt enabledBy endCursor
 fieldValueByName fields files filename hasIssuesEnabled hasNextPage hasPreviousPage hasWikiEnabled headRefName
 headRefOid headRepositoryOwner htmlUrl id includesCreatedEdit isArchived isCrossRepository isDraft isFork
 isLatest isMinimized isPrerelease isPrivate isRequired isTemplate issueType labels language languages login
 maintainerCanModify mergeCommit mergeCommitAllowed mergeMethod mergeStateStatus mergeable merged mergedAt
 mergedBy message messageBody messageHeadline milestone minimizedReason name nameWithOwner nodes number oid
 optionId organization owner pageInfo path percentCompleted permalink primaryLanguage project projectItems
 publishedAt reactionGroups rebaseMergeAllowed requestedReviewer reviewDecision reviewRequests reviews
 size slug squashMergeAllowed sshUrl startCursor startedAt state stateReason status statusCheckRollup
 subIssuesSummary submittedAt tagName targetUrl title total totalCount updatedAt url users viewerDidAuthor
 viewerPermission visibility workflow workflowRun latestReviews latestOpinionatedReviews reviewThreads
 resolvedBy isResolved commitDate committedDate authoredDate authors parents pushedDate messageHeadlineHTML
 releaseAssets downloadCount downloadUrl contentType tagCommit tarballUrl zipballUrl resourcePath";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Repository,
    Pull,
    Issue,
    Pulls,
    Issues,
    People,
    Actor,
    Related,
    Schema,
}

impl Scope {
    // A field's name is interpreted at its actual parent, including inside
    // aliases and fragments. Following an author never selects their work.
    fn child(self, name: &str) -> Result<Self, Failure> {
        use Scope::{Actor, Issue, Issues, People, Pull, Pulls, Related, Repository, Schema};
        let next = match self {
            Schema => match name {
                "fields" | "name" => Schema,
                _ => return Err(Failure::Denied),
            },
            Actor => match name {
                "id" | "databaseId" | "login" | "name" | "slug" | "avatarUrl" | "url"
                | "__typename" | "organization" | "author" | "email" => Actor,
                _ => return Err(Failure::Denied),
            },
            Pulls | Issues | People => match name {
                "nodes" => match self {
                    Pulls => Pull,
                    Issues => Issue,
                    _ => Actor,
                },
                "totalCount" | "pageInfo" => Related,
                _ => return Err(Failure::Denied),
            },
            Repository => match name {
                "pullRequest" => Pull,
                "issue" | "issueOrPullRequest" => Issue,
                "pullRequests" => Pulls,
                "issues" => Issues,
                "owner" => Actor,
                "id" | "databaseId" | "name" | "nameWithOwner" | "url" | "sshUrl"
                | "hasIssuesEnabled" | "hasWikiEnabled" | "description" | "viewerPermission"
                | "mergeCommitAllowed" | "rebaseMergeAllowed" | "squashMergeAllowed"
                | "visibility" | "createdAt" | "updatedAt" | "isPrivate" | "isFork"
                | "isArchived" | "isTemplate" | "__typename" | "release" | "releases"
                | "defaultBranchRef" | "languages" | "primaryLanguage" => Related,
                _ => return Err(Failure::Denied),
            },
            Issue | Pull | Related => match name {
                "owner"
                | "author"
                | "organization"
                | "mergedBy"
                | "headRepositoryOwner"
                | "createdBy"
                | "requestedReviewer"
                | "enabledBy"
                | "resolvedBy" => Actor,
                "assignees" | "authors" | "users" => People,
                "pullRequest" | "issue" | "issueOrPullRequest" | "pullRequests" | "issues"
                | "release" | "releases" | "defaultBranchRef" | "languages" | "primaryLanguage" => {
                    return Err(Failure::Denied);
                }
                "projectItems" if self == Related => return Err(Failure::Denied),
                _ => Related,
            },
        };
        Ok(next)
    }
}

#[derive(Default)]
struct SelectionPolicy {
    needs: BTreeSet<&'static str>,
    node: Option<String>,
    spreads: BTreeMap<String, Scope>,
}
impl SelectionPolicy {
    fn fields(
        &mut self,
        set: &mut SelectionSet<'_, String>,
        vars: &Value,
        parent: Scope,
        fragment: bool,
    ) -> Result<(), Failure> {
        let nonempty = !set.items.is_empty();
        // The CLI also selects optional relatives (the fork's parent or the
        // head repo). Never request a second repository even for display.
        set.items.retain(|s| {
            !matches!(s,Selection::Field(f) if matches!(f.name.as_str(),
            "headRepository"|"parent"|"blockedBy"|"blocking"|"subIssues"))
        });
        if nonempty && set.items.is_empty() {
            return Err(Failure::Denied);
        }
        for item in &mut set.items {
            match item {
                Selection::Field(f) => {
                    if !f.directives.is_empty() {
                        return Err(Failure::Denied);
                    }
                    let name = f.name.as_str();
                    let child = parent.child(name)?;
                    match name {
                        "pullRequest" | "pullRequests" => {
                            self.needs.insert("pull_requests:read");
                        }
                        "issueOrPullRequest" => {
                            self.needs.extend(["issues:read", "pull_requests:read"]);
                        }
                        "issue" | "issues" => {
                            self.needs.insert("issues:read");
                        }
                        "release" | "releases" => {
                            self.needs.insert("contents:read");
                        }
                        "statusCheckRollup" => {
                            self.needs.extend(["checks:read", "statuses:read"]);
                        }
                        "workflowRun" => {
                            self.needs.insert("actions:read");
                        }
                        _ if !FIELDS
                            .split_ascii_whitespace()
                            .any(|allowed| allowed == name) =>
                        {
                            return Err(Failure::Denied);
                        }
                        _ => {}
                    }
                    for (k, _) in &f.arguments {
                        match k.as_str() {
                            "pullRequestId"
                                if name == "isRequired"
                                    && Some(argument(f, k, vars)?) == self.node => {}
                            "number" | "first" | "last" | "after" | "before" | "orderBy"
                            | "filterBy" | "states" | "baseRefName" | "headRefName" | "labels"
                            | "name" | "tagName" | "includeDeprecated" | "author" | "assignee"
                            | "mentioned" => {}
                            _ => return Err(Failure::Denied),
                        }
                    }
                    self.fields(&mut f.selection_set, vars, child, fragment)?;
                }
                Selection::InlineFragment(f) if f.directives.is_empty() => {
                    self.fields(&mut f.selection_set, vars, parent, fragment)?;
                }
                Selection::FragmentSpread(f) if f.directives.is_empty() && !fragment => {
                    if self
                        .spreads
                        .insert(f.fragment_name.clone(), parent)
                        .is_some_and(|old| old != parent)
                    {
                        return Err(Failure::Denied);
                    }
                }
                _ => return Err(Failure::Denied),
            }
        }
        Ok(())
    }

    fn roots(
        &mut self,
        fields: &mut SelectionSet<'_, String>,
        repo: &RepoName,
        vars: &Value,
    ) -> Result<(), Failure> {
        let roots = fields.items.len();
        for item in &mut fields.items {
            let Selection::Field(field) = item else {
                return Err(Failure::Denied);
            };
            if !field.directives.is_empty() {
                return Err(Failure::Denied);
            }
            match field.name.as_str() {
                "repository" if field.arguments.len() == 2 && roots == 1 => {
                    if !argument(field, "owner", vars)?.eq_ignore_ascii_case(repo.owner())
                        || !argument(field, "name", vars)?.eq_ignore_ascii_case(repo.name())
                    {
                        return Err(Failure::Denied);
                    }
                }
                "node" if field.arguments.len() == 1 && roots == 1 => {
                    let id = argument(field, "id", vars)?;
                    if !node_id(&id) {
                        return Err(Failure::Denied);
                    }
                    self.node = Some(id);
                    self.needs.insert("pull_requests:read");
                }
                "__type"
                    if field.arguments.len() == 1
                        && matches!(
                            argument(field, "name", vars)?.as_str(),
                            "WorkflowRun"
                                | "PullRequest"
                                | "StatusCheckRollupContextConnection"
                                | "Release"
                                | "Issue"
                                | "CheckRun"
                        ) => {}
                _ => return Err(Failure::Denied),
            }
            let parent = match field.name.as_str() {
                "repository" => Scope::Repository,
                "node" => Scope::Pull,
                _ => Scope::Schema,
            };
            self.fields(&mut field.selection_set, vars, parent, false)?;
        }
        Ok(())
    }
}

fn mutation(
    set: &SelectionSet<'_, String>,
    vars: &Value,
) -> Result<(String, Payload, Binding), Failure> {
    let [Selection::Field(f)] = set.items.as_slice() else {
        return Err(Failure::Denied);
    };
    if f.alias.is_some()
        || !f.directives.is_empty()
        || !matches!(f.arguments.as_slice(),[(k,q::Value::Variable(v))] if k=="input" && v=="input")
        || !rest::object(vars, &["input"])
    {
        return Err(Failure::Denied);
    }
    let input = &vars["input"];
    let id = |key: &str| {
        input[key]
            .as_str()
            .filter(|s| node_id(s))
            .map(str::to_owned)
            .ok_or(Failure::Denied)
    };
    let (query, right, binding) = match f.name.as_str() {
        "createPullRequest"
            if rest::object(
                input,
                &[
                    "baseRefName",
                    "headRefName",
                    "title",
                    "body",
                    "draft",
                    "maintainerCanModify",
                    "repositoryId",
                ],
            ) && input["headRefName"].as_str().is_some_and(rest::branch)
                && input["baseRefName"].as_str().is_some_and(rest::branch)
                && rest::string(input, "title") =>
        {
            (
                "mutation($input:CreatePullRequestInput!){createPullRequest(input:$input){pullRequest{id url}}}",
                "pull_requests:write",
                Binding::Repository(id("repositoryId")?),
            )
        }
        "createIssue"
            if rest::object(input, &["repositoryId", "title", "body"])
                && rest::string(input, "title") =>
        {
            (
                "mutation($input:CreateIssueInput!){createIssue(input:$input){issue{id url number}}}",
                "issues:write",
                Binding::Repository(id("repositoryId")?),
            )
        }
        "addComment"
            if rest::object(input, &["subjectId", "body"]) && rest::string(input, "body") =>
        {
            (
                "mutation($input:AddCommentInput!){addComment(input:$input){commentEdge{node{url}}}}",
                "issues:write,pull_requests:read",
                Binding::Subject(id("subjectId")?),
            )
        }
        "mergePullRequest"
            if rest::object(
                input,
                &[
                    "pullRequestId",
                    "expectedHeadOid",
                    "mergeMethod",
                    "commitHeadline",
                    "commitBody",
                ],
            ) && input["expectedHeadOid"].as_str().is_some_and(rest::oid)
                && matches!(
                    input["mergeMethod"].as_str(),
                    Some("SQUASH" | "MERGE" | "REBASE")
                ) =>
        {
            (
                "mutation($input:MergePullRequestInput!){mergePullRequest(input:$input){clientMutationId}}",
                "contents:write,pull_requests:read",
                Binding::Pull(id("pullRequestId")?),
            )
        }
        _ => return Err(Failure::Denied),
    };
    Ok((
        right.into(),
        Payload::Json(json!({"query":query,"variables":vars}).to_string()),
        binding,
    ))
}

pub(super) fn classify(
    repo: &RepoName,
    bytes: &[u8],
) -> Result<(String, Payload, Binding), Failure> {
    let body: Document = serde_json::from_slice(bytes).map_err(|_| Failure::Invalid)?;
    if !bounded(&body.query) || !(body.variables.is_object() || body.variables.is_null()) {
        return Err(Failure::Invalid);
    }
    let mut doc = q::parse_query::<String>(&body.query).map_err(|_| Failure::Invalid)?;
    let mut rules = SelectionPolicy::default();
    let mut operations = 0;
    let total = doc.definitions.len();
    for definition in &mut doc.definitions {
        match definition {
            Definition::Operation(OperationDefinition::Query(query))
                if query.directives.is_empty() =>
            {
                operations += 1;
                rules.roots(&mut query.selection_set, repo, &body.variables)?;
            }
            Definition::Operation(OperationDefinition::SelectionSet(set)) => {
                operations += 1;
                rules.roots(set, repo, &body.variables)?;
            }
            Definition::Operation(OperationDefinition::Mutation(m))
                if total == 1 && m.directives.is_empty() =>
            {
                return mutation(&m.selection_set, &body.variables);
            }
            Definition::Fragment(f) if f.directives.is_empty() => {}
            _ => return Err(Failure::Denied),
        }
    }
    for definition in &mut doc.definitions {
        if let Definition::Fragment(f) = definition {
            let scope = rules.spreads.remove(&f.name).ok_or(Failure::Denied)?;
            let q::TypeCondition::On(kind) = &f.type_condition;
            if !matches!(
                (scope, kind.as_str()),
                (Scope::Repository, "Repository")
                    | (Scope::Issue, "Issue")
                    | (Scope::Pull, "PullRequest")
            ) {
                return Err(Failure::Denied);
            }
            rules.fields(&mut f.selection_set, &body.variables, scope, true)?;
        }
    }
    if operations != 1 || !rules.spreads.is_empty() {
        return Err(Failure::Denied);
    }
    if rules.needs.is_empty() {
        rules.needs.insert("metadata:read");
    }
    let rights = rules.needs.into_iter().collect::<Vec<_>>().join(",");
    let binding = rules.node.map_or(Binding::Direct, Binding::Pull);
    let payload = json!({"query":doc.to_string(),"variables":body.variables});
    Ok((rights, Payload::Json(payload.to_string()), binding))
}
