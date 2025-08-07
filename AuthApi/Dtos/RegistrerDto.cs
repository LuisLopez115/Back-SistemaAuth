namespace AuthApi.Dtos
{
    public class RegistrerDto
    {

        public string Email { get; set; } = string.Empty;

        public string FullName { get; set; } = string.Empty;

        public string Password { get; set; } = string.Empty;

        public List<string>? Roles { get; set; } 
        

    }
}
