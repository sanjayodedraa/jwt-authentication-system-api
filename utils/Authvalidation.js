const {z, email} = require("zod");

const registerSchema = z.object({

    name: z.string()
          .trim()
          .min(2,"Name must be atleast two characters")
          .max(100,"name must be atmost 100 characters"),

        email: z.email("Enter a valid email address")
        .trim()
        .max(255, "Email must be at most 255 characters"),

        password: z.string()
        .min(8, "Password must be at least 8 characters")
        .max(72, "Password is too long for bcrypt")

});
const loginSchema = z.object({

  email : z.email().trim(),
  password :z.string().min(1,"password required")
});

module.exports = {registerSchema,loginSchema};