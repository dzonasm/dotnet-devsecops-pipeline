using Microsoft.AspNetCore.Mvc;
using Newtonsoft.Json;
using TodoApi.Data;
using TodoApi.Models;

namespace TodoApi.Controllers;

[ApiController]
[Route("api/[controller]")]
public class TodosController : ControllerBase
{
    private readonly TodoRepository _repository = new();

    // Uses the SQL-injection-prone repository method (GT-C01).
    [HttpGet("search")]
    public IActionResult Search([FromQuery] string title)
    {
        var items = _repository.SearchTodos(title);
        return Ok(items);
    }

    // GT-C06 (CWE-502): insecure deserialization.
    // TypeNameHandling.All allows an attacker to instantiate arbitrary types.
    [HttpPost("import")]
    public IActionResult Import([FromBody] string payload)
    {
        var settings = new JsonSerializerSettings
        {
            TypeNameHandling = TypeNameHandling.All
        };
        var item = JsonConvert.DeserializeObject<TodoItem>(payload, settings);
        return Ok(item);
    }

    // GT-C07 (CWE-79): reflected XSS via unencoded HTML output.
    [HttpGet("preview")]
    public ContentResult Preview([FromQuery] string title)
    {
        // VULNERABLE: user input written straight into an HTML response.
        var html = "<html><body><h1>Todo: " + title + "</h1></body></html>";
        return new ContentResult
        {
            Content = html,
            ContentType = "text/html"
        };
    }
}
