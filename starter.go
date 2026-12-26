package guard

import "encoding/json"

// StarterConfig returns Doxa's default Shield rules, the ones every app starts with: starterConfig in
// src/guard/index.ts, which starterJSON in lists.go is generated from. They block from day one; set the mode to shadow
// to only watch.
//
// Search engines and AI crawlers are not caught by them for reading pages: crawlers give their name, are not attack
// tools, never sign in or post forms, and never use TRACE or CONNECT. That is why there is no limit on the whole site,
// no "fake browser" check on public pages, and why the behaviour rule does not count pages not found, server errors or
// 401 and 403 answers.
func StarterConfig() Config {
	var cfg Config
	if err := json.Unmarshal([]byte(starterJSON), &cfg); err != nil {
		panic("doxa guard: the built-in rules are damaged: " + err.Error()) // the tests would have caught it
	}
	return cfg
}
