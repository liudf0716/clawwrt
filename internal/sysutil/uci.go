package sysutil

import (
	"fmt"
	"os/exec"
	"strings"
	"sync"
)

type UCI struct {
	mu         sync.Mutex
	bin        string
	argsPrefix []string
}

func NewUCI() *UCI {
	return &UCI{bin: "uci"}
}

// NewUCIWithConfig creates a UCI helper using a specific uci binary and base flags (e.g. -c <dir>).
func NewUCIWithConfig(bin string, argsPrefix ...string) *UCI {
	if strings.TrimSpace(bin) == "" {
		bin = "uci"
	}
	prefix := make([]string, len(argsPrefix))
	copy(prefix, argsPrefix)
	return &UCI{
		bin:        bin,
		argsPrefix: prefix,
	}
}

func (u *UCI) command(args ...string) *exec.Cmd {
	bin := u.bin
	if bin == "" {
		bin = "uci"
	}
	fullArgs := make([]string, 0, len(u.argsPrefix)+len(args))
	fullArgs = append(fullArgs, u.argsPrefix...)
	fullArgs = append(fullArgs, args...)
	return exec.Command(bin, fullArgs...)
}

func (u *UCI) Get(config, section, option string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	path := fmt.Sprintf("%s.%s.%s", config, section, option)
	if option == "" {
		path = fmt.Sprintf("%s.%s", config, section)
	}
	out, err := u.command("-q", "get", path).Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func (u *UCI) Set(config, section, option, value string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	target := fmt.Sprintf("%s.%s.%s=%s", config, section, option, value)
	if option == "" {
		target = fmt.Sprintf("%s.%s=%s", config, section, value)
	}

	return u.command("set", target).Run()
}

func (u *UCI) Commit(config string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	return u.command("commit", config).Run()
}

func (u *UCI) Delete(config, section, option string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	path := fmt.Sprintf("%s.%s.%s", config, section, option)
	if option == "" {
		path = fmt.Sprintf("%s.%s", config, section)
	}

	return u.command("delete", path).Run()
}

func (u *UCI) Add(config, sectionType string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	out, err := u.command("add", config, sectionType).Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func (u *UCI) AddList(config, section, option, value string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	return u.command("add_list", fmt.Sprintf("%s.%s.%s=%s", config, section, option, value)).Run()
}

func (u *UCI) DelList(config, section, option, value string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	return u.command("del_list", fmt.Sprintf("%s.%s.%s=%s", config, section, option, value)).Run()
}

func (u *UCI) Show(config string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	out, err := u.command("show", config).Output()
	return string(out), err
}

func (u *UCI) SetList(config, section, option string, values []string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	// First delete existing list
	_ = u.command("delete", fmt.Sprintf("%s.%s.%s", config, section, option)).Run()

	for _, v := range values {
		err := u.command("add_list", fmt.Sprintf("%s.%s.%s=%s", config, section, option, v)).Run()
		if err != nil {
			return err
		}
	}
	return nil
}

func (u *UCI) GetSections(config, sectionType string) ([]string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	out, err := u.command("show", config).Output()
	if err != nil {
		return nil, err
	}

	return parseUCISections(string(out), config, sectionType), nil
}

func parseUCISections(out, config, sectionType string) []string {
	if config == "" || sectionType == "" {
		return nil
	}
	prefix := config + "."
	var sections []string
	lines := strings.Split(out, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		eqParts := strings.SplitN(line, "=", 2)
		if len(eqParts) != 2 {
			continue
		}
		lhs := strings.TrimSpace(eqParts[0])
		rhs := strings.TrimSpace(eqParts[1])
		// Section definitions have unquoted RHS equal to sectionType;
		// option/list lines single-quote their values on the RHS.
		if rhs != sectionType {
			continue
		}
		if !strings.HasPrefix(lhs, prefix) {
			continue
		}
		sectionName := strings.TrimPrefix(lhs, prefix)
		if sectionName == "" {
			continue
		}
		sections = append(sections, sectionName)
	}
	return sections
}

func (u *UCI) GetList(config, section, option string) ([]string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	out, err := u.command("-q", "get", fmt.Sprintf("%s.%s.%s", config, section, option)).Output()
	if err != nil {
		return nil, err
	}

	return strings.Fields(string(out)), nil
}
