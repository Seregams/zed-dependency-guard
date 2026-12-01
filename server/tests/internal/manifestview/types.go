package manifestview

type manifest struct {
	Path             string            `json:"path"`
	Dependencies     []dependency      `json:"dependencies"`
	PlatformVersions map[string]string `json:"platformVersions,omitempty"`
}

type dependency struct {
	Name             string `json:"name"`
	Section          string `json:"section"`
	Scope            string `json:"scope"`
	Kind             string `json:"kind"`
	Ecosystem        string `json:"ecosystem"`
	Package          string `json:"package"`
	Requirement      string `json:"requirement"`
	NameRange        string `json:"nameRange"`
	NameText         string `json:"nameText"`
	SpecRange        string `json:"specRange"`
	SpecText         string `json:"specText"`
	RequirementRange string `json:"requirementRange"`
	RequirementText  string `json:"requirementText"`
}
