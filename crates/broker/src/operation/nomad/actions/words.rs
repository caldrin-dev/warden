//! What warden says of each action, and how far it reaches: the only source for every page,
//! the notification and the audit log.

use super::Action;
use crate::operation::permission::{Reach, Words};

/// Words that hold for one call and for any number of them.
const fn both(said: &'static str) -> Words {
    Words {
        call: said,
        job: None,
        rule: (said, ""),
    }
}

/// `call` for one call, and `rule` around the job, the node or the variable that a rule names.
const fn words(call: &'static str, rule: (&'static str, &'static str)) -> Words {
    Words {
        call,
        job: None,
        rule,
    }
}

/// [`words`] of an action whose body can name a job, with `job` before that name.
const fn job_words(
    call: &'static str,
    job: &'static str,
    rule: (&'static str, &'static str),
) -> Words {
    Words {
        call,
        job: Some(job),
        rule,
    }
}

const NODE_STATUS: Words = words(
    "read one node’s status, scheduling state and capacity",
    ("read status, scheduling state and capacity for node", ""),
);

impl Action {
    /// See [`crate::operation::permission::Action::words`].
    pub(in crate::operation) const fn words(&self) -> Words {
        match self {
            Self::ListJobs => both("list the jobs"),
            Self::SearchJobs => both("search the jobs by their stored values"),
            Self::ReadJob => words("read a job", ("read job", "")),
            Self::PlanJob => job_words(
                "plan a version of a job",
                "plan a version of job",
                ("plan any version of job", ""),
            ),
            Self::DeployJob => job_words(
                "deploy a version of a job",
                "deploy a version of job",
                ("deploy any version of job", ""),
            ),
            Self::StopJob => words("stop a job", ("stop job", "")),
            Self::PurgeJob => words(
                "stop a job and delete it for good",
                ("stop job", "and delete it for good"),
            ),
            Self::StopJobEverywhere => words(
                "stop a job in every region",
                ("stop job", "in every region"),
            ),
            Self::PurgeJobEverywhere => words(
                "stop a job in every region and delete it for good",
                ("stop job", "in every region and delete it for good"),
            ),
            Self::ScaleJob => words("scale a job", ("scale job", "to any size")),
            Self::DispatchJob => words(
                "start a run of a job with the agent’s input",
                ("start runs of job", "with any input"),
            ),
            Self::ForcePeriodic => words(
                "start a run of a periodic job now",
                ("start a run of periodic job", "at any time"),
            ),
            Self::RevertJob => words(
                "take a job back to an earlier version",
                ("take job", "back to any earlier version"),
            ),
            Self::EvaluateJob => words(
                "have Nomad schedule a job again",
                ("have Nomad schedule job", "again"),
            ),
            Self::ReadNodes => words(
                "read nodes and the allocations on them",
                ("read every node and the allocations on it", ""),
            ),
            Self::ReadNodeStatus => NODE_STATUS,
            Self::SearchNodes => both("search the nodes by their stored values"),
            Self::DrainNode => words(
                "start or stop draining a node",
                ("start or stop draining node", ""),
            ),
            Self::SetNodeEligibility => words(
                "set whether a node takes new work",
                ("set whether node", "takes new work"),
            ),
            Self::ListAllocations => both("list the allocations"),
            Self::SearchAllocations => both("search the allocations by their stored values"),
            Self::ReadAllocation => words("read an allocation", ("read any allocation", "")),
            Self::RestartAllocation => {
                words("restart an allocation", ("restart any allocation", ""))
            }
            Self::SignalAllocation => words(
                "send a signal to an allocation",
                ("send any signal to any allocation", ""),
            ),
            Self::StopAllocation => words("stop an allocation", ("stop any allocation", "")),
            Self::Exec => words(
                "run a command in a task",
                ("run any command in any job", ""),
            ),
            Self::ReadLogs => words("read the logs of a task", ("read the logs of any job", "")),
            Self::ListEvaluations => both("list the evaluations"),
            Self::SearchEvaluations => both("search the evaluations by their stored values"),
            Self::ReadEvaluation => words("read an evaluation", ("read any evaluation", "")),
            Self::ListDeployments => both("list the deployments"),
            Self::SearchDeployments => both("search the deployments by their stored values"),
            Self::ReadDeployment => words("read a deployment", ("read any deployment", "")),
            Self::ChangeDeployment => words(
                "promote, pause, resume, fail, unblock or set the health of a deployment",
                (
                    "promote, pause, resume, fail, unblock or set the health of any deployment",
                    "",
                ),
            ),
            Self::ListVariables => both("list the variables"),
            Self::SearchVariables => both("search the variables by their stored values"),
            Self::ReadVariable => words("read a variable", ("read variable", "")),
            Self::WriteVariable => words("write a variable", ("write anything to variable", "")),
            Self::DeleteVariable => words("delete a variable", ("delete variable", "")),
            Self::Unclassified { .. } => job_words(
                "send a call that warden does not know",
                "send a call that warden does not know, for job",
                ("send", "with any query and content"),
            ),
        }
    }

    /// See [`crate::operation::permission::Action::warnings`].
    pub(in crate::operation) const fn danger(&self) -> Option<&'static str> {
        Some(match self {
            Self::ListJobs
            | Self::ReadJob
            | Self::ReadNodes
            | Self::ReadNodeStatus
            | Self::ListAllocations
            | Self::ReadAllocation
            | Self::ListEvaluations
            | Self::ReadEvaluation
            | Self::ListDeployments
            | Self::ReadDeployment
            | Self::ListVariables
            | Self::ReadVariable => return None,
            Self::SearchJobs
            | Self::SearchNodes
            | Self::SearchAllocations
            | Self::SearchEvaluations
            | Self::SearchDeployments => {
                "Repeated searches can find out any stored value, also secrets that warden \
                 withholds."
            }
            // Nomad filters variables while their contents are encrypted.
            Self::SearchVariables => {
                "Repeated searches can find out the path and lock ID of any variable, not its \
                 contents."
            }
            // The answer says whether each group of the job differs from the stored one, with
            // or without `Diff`, which stands for every value that it holds.
            Self::PlanJob => {
                "Changes nothing, but repeated plans can confirm a guess of a stored value, also \
                 a secret."
            }
            Self::DeployJob => {
                "Can run any code, keep access, replace the broker or stop this job."
            }
            // Nomad compares no index on a stop.
            Self::StopJob => "Stops this job, whatever its version is by then.",
            Self::PurgeJob => {
                "Stops this job, whatever its version is by then, and deletes it for good."
            }
            Self::StopJobEverywhere => {
                "Stops this job in every region, whatever its version is by then."
            }
            Self::PurgeJobEverywhere => {
                "Stops this job in every region, whatever its version is by then, and deletes \
                 it for good."
            }
            Self::ScaleJob => "Changes how many copies of this job run, also to none.",
            Self::DispatchJob => "Runs this job with input that the agent chooses.",
            Self::ForcePeriodic => "Runs this job outside its schedule.",
            Self::RevertJob => "Can bring back code of this job that was replaced.",
            Self::EvaluateJob => "Can start this job’s allocations again.",
            Self::DrainNode => "Draining moves everything off this node.",
            Self::SetNodeEligibility => "Can keep new work off this node, or let it back on.",
            Self::WriteVariable => "Jobs that read this variable get what the agent writes.",
            Self::DeleteVariable => "Deletes this variable for good.",
            Self::RestartAllocation => "Interrupts the tasks that it restarts.",
            Self::SignalAllocation => "Can stop a task or change what it does.",
            Self::StopAllocation => "Stops every task of an allocation.",
            Self::Exec => "Can run code in a task, read its secrets and keep access.",
            Self::ReadLogs => "Returns logs, which can contain secrets.",
            Self::ChangeDeployment => "Can end a deployment, let it go on, or roll its job back.",
            Self::Unclassified { .. } => {
                "Unknown to warden: can run code, keep access or replace the broker."
            }
        })
    }

    /// See [`crate::operation::permission::Action::reach`].
    pub(in crate::operation) const fn reach(&self) -> Reach {
        match self {
            // A Nomad agent that runs the allocation itself answers these without a look at
            // the region (`rpcHandlerForAlloc`). Any other forwards them to the region.
            Self::ReadAllocation
            | Self::RestartAllocation
            | Self::SignalAllocation
            | Self::Exec
            | Self::ReadLogs => Reach::ByIdInAnyRegion,
            Self::StopAllocation
            | Self::ReadEvaluation
            | Self::ReadDeployment
            | Self::ChangeDeployment => Reach::ById,
            Self::ReadNodes
            | Self::ReadNodeStatus
            | Self::SearchNodes
            | Self::DrainNode
            | Self::SetNodeEligibility => Reach::Cluster,
            Self::StopJobEverywhere | Self::PurgeJobEverywhere => Reach::EveryRegion,
            Self::Unclassified { .. } => Reach::Unknown,
            _ => Reach::Namespace,
        }
    }
}
