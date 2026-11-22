import { error } from "console";
import dotenv from "dotenv";


dotenv.config();

if(!process.env.MONGO_URI){
    throw new Error ("MONGO_URI not available in .env");
}


if(!process.env.JWT_SECRET_KEY){
    throw new Error ("JWT_SECRET_KEY not available in .env");
}

if(!process.env.GOOGLE_CLIENT_ID){
    throw new Error ("GOOGLE_CLIENT_ID not available in .env");
}

if(!process.env.GOOGLE_CLIENT_SECRET){
    throw new Error ("GOOGLE_CLIENT_SECRET not available in .env");
}

if(!process.env.GOOGLE_USER){
    throw new Error ("GOOGLE_USER not available in .env");
}

if(!process.env.GOOGLE_REFRESH_TOKEN){
    throw new Error ("GOOGLE_REFRESH_TOKEN not available in .env");
}

const config = {
    MONGO_URI:process.env.MONGO_URI,
    JWT_SECRET_KEY:process.env.JWT_SECRET_KEY,
    GOOGLE_CLIENT_ID:process.env.GOOGLE_CLIENT_ID,
    GOOGLE_CLIENT_SECRET:process.env.GOOGLE_CLIENT_SECRET,
    GOOGLE_REFRESH_TOKEN:process.env.GOOGLE_REFRESH_TOKEN,
    GOOGLE_USER:process.env.GOOGLE_USER
}

export default config;