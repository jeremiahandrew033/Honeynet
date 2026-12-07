// Optional maintenance command. Requires local Tailwind CSS 4.1.10.
import { readFile, writeFile } from 'node:fs/promises';
import { compile } from 'tailwindcss';
const root = new URL('../src/public/', import.meta.url);
const input = await readFile(new URL('tailwind.input.css', root), 'utf8');
const compiler = await compile(input);
const candidates = ['grid','flex','flex-wrap','items-center','justify-between','gap-3','gap-4','gap-6','grid-cols-1','sm:grid-cols-2','lg:grid-cols-3','lg:grid-cols-2','min-w-0','w-full','relative','overflow-hidden','sr-only','shrink-0'];
await writeFile(new URL('tailwind.generated.css', root), compiler.build(candidates));
