import { error } from "console";
import dotenv from "dotenv";


dotenv.config();

if(!process.env.MONGO_URI){
    throw new error ("MONGO_URI not available in .env");
}


if(!process.env.JWT_SECRET_KEY){
    throw new error ("JWT_SECRET_KEY not available in .env");
}

const config = {
    MONGO_URI:process.env.MONGO_URI,
    JWT_SECRET_KEY:process.env.JWT_SECRET_KEY
}

export default config;