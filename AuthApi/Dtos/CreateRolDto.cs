using System.ComponentModel.DataAnnotations;

namespace AuthApi.Dtos
{
    public class CreateRolDto
    {

        [Required(ErrorMessage = "Role Name is requiered")]


        public string RoleName { get; set; } = null;


    }
}
