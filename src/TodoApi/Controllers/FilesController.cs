using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace TodoApi.Controllers;

[ApiController]
[Route("api/[controller]")]
public class FilesController : ControllerBase
{
    private const string StorageDir = "/var/todo/attachments";

    // GT-C03 (CWE-22): path traversal - user-controlled file name, no validation.
    [HttpGet("download")]
    public IActionResult Download([FromQuery] string fileName)
    {
        // VULNERABLE: fileName may contain "../" to escape the storage directory.
        var path = Path.Combine(StorageDir, fileName);
        var bytes = System.IO.File.ReadAllBytes(path);
        return File(bytes, "application/octet-stream");
    }

    // GT-C02 (CWE-78): OS command injection - user input passed to a shell.
    [HttpPost("convert")]
    public IActionResult Convert([FromQuery] string fileName)
    {
        // VULNERABLE: user input concatenated into a shell command.
        var psi = new ProcessStartInfo
        {
            FileName = "/bin/bash",
            Arguments = "-c \"convert " + fileName + " /tmp/out.pdf\"",
            RedirectStandardOutput = true
        };
        var process = Process.Start(psi);
        process?.WaitForExit();
        return Ok("conversion started");
    }
}
