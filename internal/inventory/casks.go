package inventory

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Casks reads Homebrew casks from <prefix>/Caskroom.
//
// The installed versions are the non-hidden folders under Caskroom/<token>/,
// which is what `brew list --cask --versions` shows. A version also needs
// its metadata folder, .metadata/<version>/, so a stray folder is not taken
// for an install. The tap and the on-request flag come from
// .metadata/INSTALL_RECEIPT.json.
type Casks struct{}

func (Casks) Name() string { return "homebrew-cask" }

func (c Casks) Collect(env Env, r *Result) {
	for _, prefix := range env.BrewPrefixes {
		room := filepath.Join(prefix, "Caskroom")
		if !isDir(room) {
			continue
		}
		r.Roots = append(r.Roots, Root{Source: c.Name(), Path: room})
		tokens, err := os.ReadDir(room)
		if err != nil {
			r.errorf(err)
			continue
		}
		for _, t := range tokens {
			if t.IsDir() && !strings.HasPrefix(t.Name(), ".") {
				c.cask(filepath.Join(room, t.Name()), t.Name(), r)
			}
		}
	}
}

func (c Casks) cask(dir, token string, r *Result) {
	if why := CheckPath(dir); why != "" {
		r.reject(c.Name(), dir, why)
		return
	}
	if !brewNameRe.MatchString(token) {
		r.reject(c.Name(), dir, fmt.Sprintf("bad cask token %q", token))
		return
	}
	var rcpt struct {
		OnRequest *bool `json:"installed_on_request"`
		Source    struct {
			Tap string `json:"tap"`
		} `json:"source"`
	}
	hasReceipt := readJSON(filepath.Join(dir, ".metadata", "INSTALL_RECEIPT.json"), &rcpt) == nil
	entries, err := os.ReadDir(dir)
	if err != nil {
		r.errorf(err)
		return
	}
	found := false
	for _, v := range entries {
		if !v.IsDir() || strings.HasPrefix(v.Name(), ".") {
			continue
		}
		loc := filepath.Join(dir, v.Name())
		if !brewVerRe.MatchString(v.Name()) {
			r.reject(c.Name(), loc, fmt.Sprintf("bad cask version %q", v.Name()))
			continue
		}
		if !isDir(filepath.Join(dir, ".metadata", v.Name())) {
			r.reject(c.Name(), loc, "no metadata for this version")
			continue
		}
		found = true
		p := Package{Ecosystem: "Homebrew-cask", Name: token, Version: v.Name(), Source: c.Name(), Location: loc}
		if hasReceipt {
			p.Direct = rcpt.OnRequest
			if tapRe.MatchString(rcpt.Source.Tap) {
				p.Tap = rcpt.Source.Tap
			}
		}
		r.Packages = append(r.Packages, p)
	}
	if !found {
		r.reject(c.Name(), dir, "no installed version")
	}
}
