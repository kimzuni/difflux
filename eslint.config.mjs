import eslint from "@eslint/js";
import tseslint from "typescript-eslint";
import stylistic from "@stylistic/eslint-plugin";
import { defineConfig } from "eslint/config";



export default defineConfig(
	{
		ignores: [
			"**/node_modules",
			"**/dist",
		],
	},
	eslint.configs.recommended,
	...tseslint.configs.recommendedTypeChecked,
	...tseslint.configs.stylisticTypeChecked,
	stylistic.configs.customize({
		indent: "tab",
		quotes: "double",
		semi: true,
		jsx: false,
		braceStyle: "1tbs",
		arrowParens: true,
	}),
	{
		rules: {
			// eslint rules: https://typescript-eslint.io/rules/

			// typescript-eslint rules: https://typescript-eslint.io/rules/

			// stylistic rules: https://eslint.style/rules
			"@stylistic/no-multiple-empty-lines": ["error", {
				max: 3,
				maxEOF: 0,
			}],
		},
	},
	{
		languageOptions: {
			parserOptions: {
				projectService: true,
				tsconfigRootDir: import.meta.dirname,
			},
		},
		rules: {
			"@typescript-eslint/no-explicit-any": "error",
			"@typescript-eslint/no-unused-vars": ["warn", { argsIgnorePattern: "^_" }],
			"@typescript-eslint/consistent-type-imports": ["error", { fixStyle: "inline-type-imports" }],
			"@typescript-eslint/no-floating-promises": "error",
			"@typescript-eslint/no-misused-promises": "error",
			"@stylistic/no-tabs": "off",
		},
	},
	{
		files: ["**/*.{js,mjs,cjs}"],
		...tseslint.configs.disableTypeChecked,
	},
);
