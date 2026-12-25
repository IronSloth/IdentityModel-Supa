using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Pages;

/// <summary>A test form with two new-password fields, which is shown again after each post.</summary>
[IgnoreAntiforgeryToken]
public class NewPasswordModel : PageModel
{
    /// <summary>A plain string property with validation rules.</summary>
    [BindProperty]
    [Required]
    [StringLength(64, MinimumLength = 8)]
    public string? Password { get; set; }

    /// <summary>A string property that is marked as a password.</summary>
    [BindProperty]
    [DataType(DataType.Password)]
    public string? TypedPassword { get; set; }

    /// <summary>Shows the form again with what was posted.</summary>
    public PageResult OnPost() => Page();
}
