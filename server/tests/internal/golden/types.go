package golden

type goldenInstalled struct {
	All      []goldenPackage  `json:"all"`
	TopLevel []goldenTopLevel `json:"topLevel"`
}

type goldenPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

type goldenTopLevel struct {
	Dependency string `json:"dependency"`
	Name       string `json:"name"`
	Version    string `json:"version"`
}
