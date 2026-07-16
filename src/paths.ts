import { homedir } from "node:os";
import { join, resolve } from "node:path";

export function spendTreePaths(): { home: string; database: string; socket: string } {
  const home = resolve(process.env.SPENDTREE_HOME ?? join(homedir(), ".spendtree"));
  return {
    home,
    database: resolve(process.env.SPENDTREE_DB ?? join(home, "spendtree.sqlite")),
    socket: resolve(process.env.SPENDTREE_SOCKET ?? join(home, "spendtree.sock")),
  };
}
