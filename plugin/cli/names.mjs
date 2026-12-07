// The npm package name, the command name and the version, read from package.json so they live in one place.
// To rename: change "name" and the one key under "bin" in package.json. Nothing else needs editing.
import { readFileSync } from "node:fs";

const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8"));

export const PACKAGE_NAME = pkg.name;
export const BIN_NAME = Object.keys(pkg.bin)[0];
export const VERSION = pkg.version;
