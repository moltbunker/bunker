package rpc

import (
	"errors"
	"regexp"
	"strings"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

// GitHubLink is restricted to public repositories, a single revision and
// an optional relative project directory. Neither host nor scheme is variable.
type GitHubLink struct {
	Owner, Repo string
	Ref         string // a branch, tag or commit; empty for the default branch
	Folder      string // inside the repository, with forward slashes; may be empty
}

var (
	gitHubOwner = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)

	gitHubPart = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)

	errGitHubLink = errors.New("that is not a link Bunker can deploy from. Use a public GitHub repository, like " +
		"https://github.com/OWNER/REPO or https://github.com/OWNER/REPO/tree/BRANCH/FOLDER")
)

func ParseGitHubLink(arg string) (GitHubLink, error) {
	var l GitHubLink
	rest, secure := strings.CutPrefix(arg, "https://")
	if !secure && strings.Contains(arg, "://") {
		return l, errors.New("Bunker fetches over https only. Start the link with https://github.com/")
	}
	rest, ok := strings.CutPrefix(rest, "github.com/")
	if !ok || strings.Contains(rest, "..") || len(arg) > 512 || strings.ContainsAny(rest, "?#@%\\ ") {
		return l, errGitHubLink
	}
	parts := strings.Split(strings.TrimSuffix(rest, "/"), "/")
	if len(parts) < 2 || len(parts) > 12 {
		return l, errGitHubLink
	}
	l.Owner, l.Repo = parts[0], strings.TrimSuffix(parts[1], ".git")
	if !gitHubOwner.MatchString(l.Owner) || !agentFollow.MatchString(l.Repo) {
		return l, errGitHubLink
	}
	switch {
	case len(parts) == 2:
		return l, nil
	case len(parts) == 4 && parts[2] == "commit" && agentCommit.MatchString(parts[3]):
		l.Ref = parts[3]
		return l, nil
	case len(parts) < 4 || parts[2] != "tree" || !agentFollow.MatchString(parts[3]):
		return l, errors.New("Bunker can't read that kind of GitHub link. Open the folder of the agent on GitHub and copy its address, " +
			"like https://github.com/OWNER/REPO/tree/BRANCH/FOLDER. A branch with a slash in its name needs the commit instead of the branch")
	}
	l.Ref = parts[3]
	for _, p := range parts[4:] {
		if !gitHubPart.MatchString(p) {
			return l, errGitHubLink
		}
	}
	l.Folder = strings.Join(parts[4:], "/")
	return l, nil
}

func GitHubFile(name string) bool {
	return gitHubPart.MatchString(name) && !strings.Contains(name, "..")
}
func GitHubCommit(ref string) bool { return agentCommit.MatchString(ref) }

func (l GitHubLink) Source(commit string) string {
	name := "github.com/" + l.Owner + "/" + l.Repo + "@" + commit
	if l.Folder != "" {
		name += "/" + l.Folder
	}
	return name
}

func (l GitHubLink) Branch(follow bool) string {
	if !follow {
		return ""
	}
	if l.Ref == "" {
		return "HEAD"
	}
	return l.Ref
}

func CheckGitHubRequest(req ControlRequest) error {
	if req == nil {
		return ErrControl
	}
	h := req.GetHeader()
	if !validControlProof(h) {
		return ErrControl
	}
	switch q := req.(type) {
	case *v1.BuildGitHubRequest:
		link, err := ParseGitHubLink(q.Link)
		if err != nil || q.Follow && GitHubCommit(link.Ref) {
			return ErrControl
		}
	case *v1.CheckFollowsRequest:
	default:
		return ErrControl
	}
	return nil
}

// Follow reports carry only fixed messages. No raw responses, compiler
// output or local paths pass through to the terminal or JSON.
const (
	FollowRetry  = "The check could not finish. Try again later."
	FollowFailed = "The project could not be built and tested on this computer."
)

func CheckGitHubReply(reply proto.Message) error {
	switch r := reply.(type) {
	case *v1.GitHubProjectReply:
		if r == nil || !identifier.MatchString(r.RequestId) || len(r.RequestId) > 128 || r.GetProject().GetRequestId() != "" || r.Source == "" || !ValidAgentFollow(r.Source, r.Branch, "", false) || !ValidAgentSource(r.Source) || CheckProjectBuildReply(r.Project) != nil {
			return ErrControl
		}
	case *v1.FollowReport:
		if r == nil || !identifier.MatchString(r.RequestId) || len(r.RequestId) > 128 || len(r.Results) > MaxAgents {
			return ErrControl
		}
		for _, result := range r.Results {
			if result == nil || !ValidAgentName(result.Name) || !ValidAgentSource(result.Update) {
				return ErrControl
			}
			switch result.Result {
			case "current":
				if result.Update != "" || result.Reason != "" {
					return ErrControl
				}
			case "built":
				if result.Update == "" || result.Reason != "" {
					return ErrControl
				}
			case "not_built":
				if result.Update == "" || result.Reason != FollowFailed {
					return ErrControl
				}
			case "later":
				if result.Reason != FollowRetry {
					return ErrControl
				}
			default:
				return ErrControl
			}
		}
	default:
		return ErrControl
	}
	return nil
}
