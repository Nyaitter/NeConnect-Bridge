package main

import (
	"os"
	"path/filepath"
)

// stateFolder は、設定や状態を置く先の名前。
// 実行ファイルの隣にそれらしい名前で並べないため、利用者のアプリ領域に置く。
const stateFolder = "SysCache"

// stateSub は、その中のさらに下の名前。
const stateSub = "App"

// 置き場所のファイル名。中身を名前から推し量られないようにする。
const (
	configFileName  = "state.dat"
	sessionFileName = "session.dat"
	logFileName     = "trace.log"
	crashFileName   = "trace_crash.log"
)

// stateDir は、設定や状態を置くフォルダを返す。
// 利用者のアプリ領域が分からない環境では、渡された場所を使う。
func stateDir(fallback string) string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		return fallback
	}
	return filepath.Join(base, stateFolder, stateSub)
}

// statePath は、置き場所のファイルのパスを返す。
func statePath(fallback, name string) string {
	dir := stateDir(fallback)
	if dir != fallback {
		_ = os.MkdirAll(dir, 0o755)
	}
	return filepath.Join(dir, name)
}

// adoptState は、前の版が実行ファイルの隣に残したファイルを置き場所へ移す。
// 移せたら元の名前は消すが、中身はそのまま残す。
func adoptState(fallback, legacyName, name string) string {
	path := statePath(fallback, name)
	if _, err := os.Stat(path); err == nil {
		return path
	}
	legacy := filepath.Join(fallback, legacyName)
	b, err := os.ReadFile(legacy)
	if err != nil {
		return path
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return legacy
	}
	_ = os.Remove(legacy)
	return path
}

// configPath は、設定ファイルのパスを返す。
func configPath(dir string) string {
	return adoptState(dir, "nctb_config.json", configFileName)
}

// sessionPath は、つないでいる入口の控えのパスを返す。
func sessionPath(dir string) string {
	return adoptState(dir, "active_socks.json", sessionFileName)
}
