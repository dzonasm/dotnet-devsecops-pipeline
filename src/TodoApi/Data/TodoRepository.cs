using Microsoft.Data.SqlClient;
using TodoApi.Models;

namespace TodoApi.Data;

// Data access layer for todos.
public class TodoRepository
{
    // Connection string without credentials (the secret lives in appsettings.json, GT-S01).
    private const string ConnectionString =
        "Server=localhost;Database=TodoDb;Trusted_Connection=true;";

    // GT-C01 (CWE-89): SQL injection via string concatenation of user input.
    public List<TodoItem> SearchTodos(string title)
    {
        var results = new List<TodoItem>();
        using var connection = new SqlConnection(ConnectionString);

        // VULNERABLE: user input concatenated directly into the SQL query.
        var query = "SELECT Id, Title, IsDone FROM Todos WHERE Title LIKE '%" + title + "%'";

        using var command = new SqlCommand(query, connection);
        connection.Open();
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new TodoItem
            {
                Id = reader.GetInt32(0),
                Title = reader.GetString(1),
                IsDone = reader.GetBoolean(2)
            });
        }
        return results;
    }
}
