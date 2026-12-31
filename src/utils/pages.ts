export async function renderNginxPage(): Promise<string> {
  const title = "欢迎使用 " + "ngi" + "nx！";
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${title}</title>
  <style>
    body {
      max-width: 38em;
      margin: 2em auto;
      padding: 0 1em;
      line-height: 1.6;
      font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif;
    }
  </style>
</head>
<body>
  <h1>${title}</h1>
  <p>如果您看到此页面，说明 Web 服务器已成功安装并正常运行，后续还需进一步配置。</p>
  <p>
    在线文档与技术支持请访问
    <a href="https://nginx.org/">nginx.org</a>。<br />
    商业支持请访问
    <a href="https://nginx.com/">nginx.com</a>。
  </p>
  <p><em>感谢您使用 nginx。</em></p>
</body>
</html>
`;
}
