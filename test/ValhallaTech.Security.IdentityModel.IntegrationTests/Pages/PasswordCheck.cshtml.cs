using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Pages;

/// <summary>A test form that gives a user the posted password, through the app's user manager.</summary>
[IgnoreAntiforgeryToken]
public class PasswordCheckModel(UserManager<IdentityUser> manager) : PageModel
{
    /// <summary>The posted password. MVC binds a blank field to null.</summary>
    [BindProperty]
    public string? Password { get; set; }

    /// <summary>What the user manager answered. Null before a post.</summary>
    public IdentityResult? Result { get; private set; }

    /// <summary>Checks the posted password and shows the answer.</summary>
    public async Task<PageResult> OnPostAsync()
    {
        // The "!" passes the null of a blank field on, as an app does. The password validators give the answer.
        Result = await manager.AddPasswordAsync(new IdentityUser("user"), Password!);

        return Page();
    }
}
