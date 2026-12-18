/** e.g. https://github.com/juice-shop/juice-shop.git -> Juice-shop-sast-report.pdf */
export function reportFileName(target: string, scanType: string): string {
  const last =
    target
      .split("?")[0]
      .replace(/[/\\]+$/, "")
      .split(/[/\\]/)
      .pop() ?? "";
  const name =
    last
      .replace(/\.(git|zip|apk|exe|dll)$/i, "")
      .replace(/[^A-Za-z0-9._-]+/g, "-")
      .replace(/^[-._]+|[-._]+$/g, "") || "Secureflow";
  return `${name[0].toUpperCase()}${name.slice(1)}-${scanType}-report.pdf`;
}
