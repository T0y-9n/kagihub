import ts from 'typescript'

export function jsxAttribute(source: string, component: string, attribute: string): string | undefined {
  const file = ts.createSourceFile('source.tsx', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)

  function find(node: ts.Node): string | undefined {
    if ((ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) && node.tagName.getText(file) === component) {
      for (const prop of node.attributes.properties) {
        if (ts.isJsxAttribute(prop) && prop.name.getText(file) === attribute) return prop.initializer?.getText(file)
      }
    }
    return node.forEachChild(find)
  }

  return find(file)
}
