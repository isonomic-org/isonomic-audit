import { z } from "zod";
const schema = z.object({ name: z.string() }).passthrough();
import { z } from "zod";
const input = z.object({ id: z.string() }).passthrough();
const parsed = input.parse(req.body);
await db.insert(users).values(parsed);
import { z } from "zod";
const schema = z.object({}).passthrough();
await db.update(users).set(parsed);
import { z } from "zod";
export const userInput = z.object({ name: z.string() }).strict().passthrough();
import { z } from "zod";
const s = z
  .object({ name: z.string() })
  .passthrough();