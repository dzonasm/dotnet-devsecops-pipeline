using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;

namespace TodoApi.Controllers;

// INTENTIONALLY VULNERABLE stub. This is NOT a real authentication system -
// it only contains insecure patterns so static scanners have something to detect.
[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase
{
    // GT-S03: hardcoded JWT secret (secret scanners).
    private const string JwtSecret = "s3cr3t-jwt-signing-key-do-not-share-1234567890";

    // GT-S06: hardcoded admin password.
    private const string AdminPassword = "Admin123!";

    // GT-C08 (CWE-321): hardcoded cryptographic (AES) key in source.
    private static readonly byte[] AesKey = Encoding.UTF8.GetBytes("1234567890123456");

    // GT-C04 (CWE-327): weak hashing algorithm (MD5) for passwords.
    private static string HashPassword(string password)
    {
        using var md5 = MD5.Create();
        var bytes = md5.ComputeHash(Encoding.UTF8.GetBytes(password));
        return Convert.ToHexString(bytes);
    }

    // GT-C05 (CWE-338): insecure randomness for a security token.
    private static string GenerateResetToken()
    {
        var random = new Random();
        var token = new StringBuilder();
        for (var i = 0; i < 16; i++)
        {
            token.Append(random.Next(0, 9));
        }
        return token.ToString();
    }

    [HttpPost("login")]
    public IActionResult Login([FromQuery] string username, [FromQuery] string password)
    {
        var hashed = HashPassword(password);
        // Trivial, insecure comparison - demo only.
        if (username == "admin" && password == AdminPassword)
        {
            return Ok(new { token = JwtSecret, hash = hashed });
        }
        return Unauthorized();
    }

    [HttpPost("reset")]
    public IActionResult Reset()
    {
        return Ok(new { resetToken = GenerateResetToken(), keyLength = AesKey.Length });
    }
}
