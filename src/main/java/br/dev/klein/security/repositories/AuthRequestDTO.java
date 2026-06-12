
package br.dev.klein.security.repositories;
import jakarta.validation.constraints.Email; 
import jakarta.validation.constraints.NotNull; 
import org.hibernate.validator.constraints.Length; 


public class AuthRequestDTO {

    private String email;
    private String password;

    public String getEmail() {
        return email;
    }

    public String getPassword() {
        return password;
    }
}
