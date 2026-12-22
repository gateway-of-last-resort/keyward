package config

type TokenType int

const (
	EMPTY TokenType = iota
	COMMENT
	HOST
	MATCH
	PARAM
)

type ValidationLevel int

const (
	LevelWarning ValidationLevel = iota
	LevelError
)

type Token struct {
	Type    TokenType
	Key     string // for PARAM/HOST/MATCH
	Value   string // for PARAM/HOST/MATCH, without Comment
	Comment string // trailing "# ..." with the whitespace before it
	Sep     string // " " or "="
	Raw     string // original str for raw data
	LineNum int    // for errors

	// fromFile is set when Raw holds the line exactly as it was read, its own
	// '\r' included. It is false for the empty token after a file's final
	// newline and for a Raw rebuilt by an edit, which take the file's line ending.
	fromFile bool
}
type Block struct {
	IsGlobal bool    // true for everything before first Host
	Pattern  string  // everything after Host/Match
	IsMatch  bool    // diff Match from Host
	Tokens   []Token // all lines including empty and comments
}
type Config struct {
	Path     string
	Global   Block
	Blocks   []Block
	Modified bool
	Original []byte
}

// ValidationResult is one finding of ValidateBlock or ValidateConfig. TokenIdx
// is the index into Block.Tokens of the line it is about.
type ValidationResult struct {
	Block    *Block
	TokenIdx int
	Line     int
	Field    string
	Message  string
	Level    ValidationLevel
}

type ParamResult struct {
	Value string
	Line  int
	Index int // into Block.Tokens
}
